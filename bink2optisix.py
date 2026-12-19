"""bink2optisix: bink2rpf (custom RPFs) plus graphics switches and a disk cache read from optisix.ini.

Bink2Scarlett.dll gets one section (.optisix) whose stub runs before the original DllMain.
It patches the RPF signature verifier, then each site its ini key asks for.
The ini is read at every game start from the DLL's folder, so editing it or moving the game needs
no re-patching.

    python bink2optisix.py "E:\\path\\to\\game"

Works on an unpatched DLL or over bink2rpf (it starts again from Bink2Scarlett.dll.orig).
An optisix.ini with the old key names is converted; the old one is kept as optisix.ini.old.
Undo: copy Bink2Scarlett.dll.orig back.
"""
import re
import struct
import sys
from pathlib import Path

import pefile

import bink2rpf

SECTION = b".optisix"
IMPORTS = bink2rpf.IMPORTS + [
    ("kernel32.dll", "GetPrivateProfileIntW"),
    ("api-ms-win-core-libraryloader-l1-2-0.dll", "GetModuleFileNameW"),
    ("kernel32.dll", "SetEnvironmentVariableW"),
]
INI_NAME = "optisix.ini"
PATH_CHARS = 1024
# The disk cache ([Disk] in the ini): diskcache.c built by build_diskcache.py, called at its first byte
# as start(ini path, cache MB, preload MB). It finds its own imports.
DISK_CODE = Path(__file__).with_name("diskcache.bin").read_bytes()
DISK_DEFAULTS = {"DiskCache": 0, "DiskCacheMaxMB": 4096, "PreloadMaxMB": 2048}    # for a missing key

# (ini key, RVA, expected bytes, written bytes). Key None = always. Same build, sites and
# bytes as _old_optisix\SRC\lib.rs. Each applies when its key is 1 to 255.
FMADD_OPACITY, ZERO_XMM2 = "c4e279a9d1", "c5e857d290"
SWITCHES = [
    (None, bink2rpf.RVA, bink2rpf.EXPECT.hex(), "b001c3"),  # RPF9, first
    ("DisableMainShadows", 0x146E4C9, "4180e001", "4180e000"),
    ("DisableWorldContactShadows", 0x5AD0BC5, FMADD_OPACITY, ZERO_XMM2),
    ("DisableWorldContactShadows", 0x5AD0C2E, FMADD_OPACITY, ZERO_XMM2),
    ("DisableWorldContactShadows", 0x5AD0C97, FMADD_OPACITY, ZERO_XMM2),
    ("DisablePedContactShadows", 0x5AD0D00, FMADD_OPACITY, ZERO_XMM2),
    ("DisableLocalLightShadows", 0x16C8A1A, "7417", "eb17"),
    ("DisableLocalLightShadows", 0x16C8A70, "4584ff", "4531ff"),
    ("DisableLocalLightShadows", 0x3E280E, "4885c9742b", "31c990"),
    ("DisableScreenSpaceReflections", 0x359653A, "0f857b100000", "90e9"),  # reflections pass
    ("DisableScreenSpaceReflections", 0x4D57CD, "0f8594000000", "90e9"),  # their denoiser
    ("DisableMotionBlur", 0x88DC60, "4883ec28", "31c0c3"),  # "enabled?" returns 0
    # More post effects and passes, sites and bytes from _old_optisix (never tested in game).
    # Its water reflections patch is left out: it crashes.
    ("DisableBloom", 0x17BF400, "e8bb331201", "0f1f440000"),  # downsample call
    ("DisableBloom", 0x17BF4C1, "e8da471201", "0f1f440000"),  # upsample call
    ("DisableLensFlares", 0x28F5D1E, "0f849d000000", "90e9"),  # sun flare
    ("DisableLensFlares", 0x28F699B, "0f8582160000", "90e9"),  # screen flares
    ("DisableHeatHaze", 0x17BDEA7, "0f840f010000", "90e9"),
    ("DisablePuddles", 0x328EF62, "0f8429050000", "90e9"),
    ("DisableLightCoronas", 0x146C320, "5541574156", "c3"),  # light halo sprites
    ("DisableBlurredEdges", 0x17C1354, "7448", "eb48"),
    ("DisableWaterFoam", 0xD30DE7, "0f85fe010000", "90e9"),  # wakes: compute pass
    ("DisableWaterFoam", 0xD9FAA2, "0f85a2040000", "90e9"),  # and draw pass
    # Exposure spot meter 0x496970: the guards of its aiming and fast-movement blocks, each of which
    # brings a black vignette (VODKA's aim_vignette).
    ("DisableAimVignette", 0x496AAF, "803df60f7007017527", "803df60f700701eb27"),
    ("DisableAimVignette", 0x496B47, "a8400f94c108d9f6c1017543", "a8400f94c108d9f6c101eb43"),
    ("DisableTurbulentDistortion", 0x290A3C3, "743c", "eb3c"),
    ("DisableLocalExposure", 0x10D4716, "0f855b030000", "90e9"),  # may leave exposure wrong
    ("DisableSubsurfaceScattering", 0x25EE9DE, "e81da1ffff", "0f1f440000"),  # subsurface: skin may go black
    ("DisableSubsurfaceScattering", 0x25EE9E8, "e853d3ffff", "0f1f440000"),
    ("DisableClouds", 0x12592CD, "e84e260202", "0f1f440000"),  # clouds: call 0x327B920 skipped
    ("DisableSkyDome", 0x337C9A3, "740d4883c468", "9090"),  # sky dome draw: its own early return
    # Ray-tracing structures: the two BuildRaytracingAccelerationStructureBatched2X wrappers and
    # the bvh_skinning pass, each made to return at once. Alone this can leave the lighting black:
    # see ENVIRONMENT.
    ("DisableRayTracing", 0xFE4E50, "55415741564155", "c3"),
    ("DisableRayTracing", 0x2490110, "55415741564155", "c3"),
    ("DisableRayTracing", 0x3260DB0, "55415741564155", "c3"),
]

# (ini key, variable, value): what DisableRayTracing also sets in VODKA's process. With LARP_RT=off
# every ray is traced against an empty structure, so it misses and the game's shaders light the scene
# by their miss path (sky, probes) instead of reading structures nobody built. VODKA reads it at the
# first ray-tracing call, after this DllMain. A card without DXR 1.1 gets the same misses from the
# custom VODKA's translator (`ray_miss` in larp-shader); stock VODKA drops those programs (black).
# Not covered: a Radeon with ray tracing, where VODKA drops programs over structures not built yet
# (LARP_DROP_UNBUILT_RT, on by default there because tracing the empty one can hang the card).
# LARP_MIP_BIAS is added to the bias of every sampler the game makes, so it reads that many levels
# coarser, also in textures without streaming bands. It saves GPU texture reads, not memory or disk.
# (ini key, variable, value, (lowest, highest) ini value that applies it)
ON = (1, 255)
ENVIRONMENT = [
    ("DisableRayTracing", "LARP_RT", "off", ON),
    ("TextureReduction", "LARP_MIP_BIAS", "3", (3, 3)),
    ("TextureReduction", "LARP_MIP_BIAS", "6", (4, 4)),
    ("TextureReduction", "LARP_MIP_BIAS", "10", (5, 5)),
    ("TextureReduction", "LARP_MIP_BIAS", "15", (6, 255)),
]

# (ini key, RVA, expected, written, (lowest, highest) ini value that applies it)
PATCHES = [(*switch, ON) for switch in SWITCHES]

# LOD. 0x3E571F0 computes the frame's LOD distance scale as factors x the settings' LOD scale.
# `call 0x45F460 / mov rax, [0xA02CF00] / vmovaps xmm7, xmm0` (that setting, clamped to >= 1 in
# some modes) becomes `vmovss xmm7, [one of the game's constants] / mov rax, [0xA02CF00] / nop`.
LOD_RVA, LOD_INSN = 0x3E573E6, "e8758060fc488b050e5b1d06c5f828f8"
LOD_CONSTS = {
    1: (0.25, 0x6159CA4),
    2: (0.1, 0x5FC7020),
    3: (0.05, 0x6159B18),
    4: (0.01, None),
    5: (0.001, None),
    6: (0.0001, None),
}    # by LODReduction


def lod_write(constant_rva):
    load = b"\xc5\xfa\x10\x3d" + struct.pack("<i", constant_rva - (LOD_RVA + 8))
    mov = b"\x48\x8b\x05" + struct.pack("<i", 0xA02CF00 - (LOD_RVA + 15))
    return (load + mov + b"\x90").hex()


def lod_write_imm(value):
    """mov eax, imm32 / vmovd xmm7, eax / mov rax, [0xA02CF00] (16 bytes; rax is dead before mov)."""
    load = b"\xb8" + struct.pack("<f", value) + b"\xc5\xf9\x6e\xf8"
    mov = b"\x48\x8b\x05" + struct.pack("<i", 0xA02CF00 - (LOD_RVA + 16))
    return (load + mov).hex()


LOD_MAX = max(LOD_CONSTS)
PATCHES += [
    ("LODReduction", LOD_RVA, LOD_INSN,
     lod_write_imm(value) if at is None else lod_write(at),
     (n, 255 if n == LOD_MAX else n))
    for n, (value, at) in LOD_CONSTS.items()
]

# Render scale of the game's own upscaler (from the Victory plugin). 0x7E93F0 GetRenderSize clamps the
# dynamic scale to [0.2, bound]; the bound is `vmovss xmm1,[rip+1.0]` at SCALE_RVA. Slot 9 0x28F1E70 seeds
# the dynamic scale (2/3) and 0x1FB4300 returns 1.0 or 2/3 by console: all four become the chosen constant.
# RenderScale is a percentage, rounded up to the next one listed; over 90 the game is left as it is.
# Needs the DLL to load before the upscaler starts, so it is not testable on a running game.
SCALE_RVA, SCALE_INSN = 0x7E9448, "c5fa100d88da7d05"
SCALE_SEED_RVA, SCALE_SEED = 0x28F1E78, "c78190000000abaa2a3f"
SCALE_SOURCE = [(0x1FB430D, "c5fa100547961a04"), (0x1FB4317, "c5fa1005b92b0104")]
SCALE_CONSTS = {25: (0.25, 0x6159CA4), 33: (1 / 3, 0x615A240), 40: (0.4, 0x5FC6F90),
                50: (0.5, 0x5FC6EDC), 60: (0.6, 0x615A220), 67: (2 / 3, 0x615D95C),
                75: (0.75, 0x6159B04), 80: (0.8, 0x5FC6F8C), 90: (0.9, 0x5FC6F98)}


def repoint(rva, insn, at):
    """The 8-byte `vmovss xmm,[rip+disp32]` at `rva`, repointed to the constant at `at`."""
    return (bytes.fromhex(insn)[:4] + struct.pack("<i", at - (rva + 8))).hex()


below = 0
for percent, (value, at) in SCALE_CONSTS.items():
    values = (below + 1, percent)
    PATCHES.append(("RenderScale", SCALE_RVA, SCALE_INSN, repoint(SCALE_RVA, SCALE_INSN, at), values))
    PATCHES.append(("RenderScale", SCALE_SEED_RVA, SCALE_SEED,
                    SCALE_SEED[:12] + struct.pack("<f", value).hex(), values))
    PATCHES += [("RenderScale", rva, insn, repoint(rva, insn, at), values) for rva, insn in SCALE_SOURCE]
    below = percent

# Texture streaming distance: 0x4FD0680 multiplies every material's distance by the global texture
# LOD scale (`vmulss xmm1, xmm1, [0x7453E20]`, VODKA's tex_lod_scale_global, lowest 0.25).
TEX_RVA, TEX_CONST = 0x4FD06B6, (0.05, 0x6159B18)
TEX_WRITE = (b"\xc5\xf2\x59\x0d" + struct.pack("<i", TEX_CONST[1] - (TEX_RVA + 8))).hex()
PATCHES.append(("TextureReduction", TEX_RVA, "c5f2590d62374802", TEX_WRITE, ON))

# Distance alone never reaches what is near (distance ~0 is always the finest band). The five
# calls of 0x4F50520 (distance, thresholds, 3, scale in xmm3) get `vpcmpeqd xmm3, xmm3, xmm3`
# for their scale: NaN, so no threshold is above it and every texture takes the coarsest band.
# The calls, not the function: VODKA replaces the function itself (its own also gives 0 for NaN).
BAND_SITES = [
    (0x2542E8, "c5fa109c2438010000", "c5e176db0f1f440000"),
    (0x4F502ED, "c5fa109b3c0c0000", "c5e176db0f1f4000"),
    (0x4FCAC8F, "c5f828de", "c5e176db"),
    (0x4FD056C, "c5f828de", "c5e176db"),
    (0x548E5C2, "c5fa109f3c0c0000", "c5e176db0f1f4000"),
    # Not 0x4DAB6EA / 0x4DABF9C, where requests that name their band also end: forcing those to band 0
    # is the suspect for the first mission breaking. VODKA's LARP_TEXTURE_DETAIL leaves them alone too.
]
PATCHES += [("TextureReduction", rva, expect, write, (2, 255)) for rva, expect, write in BAND_SITES]

# People. 0x4F39600(out, distance, the model's switch distance, is it already simple) says whether a person
# is drawn with its simple whole-body model instead of its separate pieces: both answers become "yes".
# The simple model is a LOD of the first piece, chosen again by distance (close up that would be the head
# alone), so 0x4F39070 stores the last LOD itself instead of calling that choice (0x51BC0, shared with others):
# mov rcx,[rsp+68h] / movzx ecx,byte [rcx+127h] / and ecx,3 / xor eax,eax / bts eax,ecx / mov rcx,[rsp+70h] /
# mov [rcx],ax / jmp 0x4F393C9.
PATCHES += [
    ("CharacterReduction", 0x4F39632, "0f96c0", "b00190", ON),
    ("CharacterReduction", 0x4F39657, "0f97c2", "b20190", ON),
    ("CharacterReduction", 0x4F392A1, "488b4c24704889f24d89f84989c148894c2420488b4c2468e8028911fbe906010000",
     "488b4c24680fb6892701000083e10331c00fabc8488b4c2470668901e90701000090", ON),
]

DISK_INI = """
[Disk]
; para discos HDD.
; 1 = la primera vez que el juego lee algo de los .rpf lo copia, en el orden en que lo pide, a
; optisix_cache.bin (en la carpeta del juego); en los arranques siguientes lo lee de ahi, de corrido.
; La primera partida escribe en el disco; la mejora se nota desde la segunda.
; Resultados en optisix_disk.txt. Para empezar de cero: borrar optisix_cache.bin y optisix_cache.idx
DiskCache=1
; tamano maximo del archivo, en MB
DiskCacheMaxMB=4096
; cuanto leer por adelantado a la RAM al arrancar, en MB. 0 = nada. Se frena si la RAM pasa el 85%
PreloadMaxMB=2048
"""

INI = """; OptiSIX - se lee en cada arranque del juego.
; Opciones DisableX:  1 = quitar el efecto   0 = dejar el efecto original

[Shadows]
; sombras principales del sol (cascadas)
DisableMainShadows=1
; sombras de contacto en pantalla: escenario / personajes
DisableWorldContactShadows=1
DisablePedContactShadows=1
; sombras de luces locales (faroles, autos, interiores)
DisableLocalLightShadows=1

[RayTracing]
; no arma las estructuras de ray tracing y hace que los rayos no golpeen nada:
; la escena se ilumina con el cielo y los probes, en vez de quedar en negro.
; En una placa sin ray tracing hace falta el VODKA custom (el original deja negro).
DisableRayTracing=1

[Reflections]
; reflejos en pantalla (SSR) y su filtrado
DisableScreenSpaceReflections=1

[LOD]
; distancia de detalle: 0 = original, 1 = 25%, 2 = 10%, 3 = 5%, 4 = 1%, 5 = 0.1%, 6 = 0.01% (lowpoly extremo)
LODReduction=6

[Textures]
; recorte de texturas: 0 = original, 1 = baja antes con la distancia,
; 2 = minima tambien de cerca (menos VRAM y menos lectura de disco),
; 3 = ademas borrosas, 4 = casi lisas, 5 = muy lisas, 6 = colores planos (3-6 alivian la placa, no la VRAM ni el disco)
TextureReduction=6

[Resolution]
; escala de render del upscaler del juego, en porcentaje. 100 = original
; valores: 90 80 75 67 60 50 40 33 25 (otro numero sube al siguiente de la lista)
RenderScale=25

[Sky]
DisableClouds=1
; cupula del cielo (otra via que las nubes)
DisableSkyDome=1

[PostProcessing]
; desenfoque de movimiento
DisableMotionBlur=1
; de aca para abajo, sin probar en el juego: activar de a pocos
; resplandor, destellos de lente, halos de luces
DisableBloom=1
DisableLensFlares=1
DisableLightCoronas=1
; vineta negra al apuntar o ir rapido
DisableAimVignette=1
; calor en el aire, bordes borrosos, distorsion turbulenta
DisableHeatHaze=1
DisableBlurredEdges=1
DisableTurbulentDistortion=1
; con riesgo: puede dejar la exposicion rara
DisableLocalExposure=0

[Water]
; sin probar: charcos, espuma de estelas
DisablePuddles=1
DisableWaterFoam=1

[Characters]
; sin probar: 1 = las personas usan siempre su modelo simple, el que el juego usa de lejos
CharacterReduction=1
; con riesgo: la piel puede quedar negra
DisableSubsurfaceScattering=0
""" + DISK_INI


def settings(text):
    """{key: (section, value)} of an ini's text."""
    out, section = {}, None
    for line in map(str.strip, text.splitlines()):
        if line.startswith("["):
            section = line.strip("[]")
        elif "=" in line and not line.startswith(";"):
            key, value = line.split("=", 1)
            out.setdefault(key.strip(), (section, value.strip()))
    return out


SECTION_OF = {key: section for key, (section, _) in settings(INI).items()}

# Key names before the sections (all in [OptiSIX]; lod-N and rs-N are handled apart).
OLD_KEYS = {
    "shadows": "DisableMainShadows", "screenshadows": "DisableWorldContactShadows",
    "pedshadows": "DisablePedContactShadows", "lightshadows": "DisableLocalLightShadows",
    "ssr": "DisableScreenSpaceReflections", "motionblur": "DisableMotionBlur", "rtbuild": "DisableRayTracing",
    "skyclouds": "DisableClouds", "sky": "DisableSkyDome", "bloom": "DisableBloom",
    "lensflare": "DisableLensFlares", "coronas": "DisableLightCoronas", "heathaze": "DisableHeatHaze",
    "blurrededges": "DisableBlurredEdges", "turbulentdisplace": "DisableTurbulentDistortion",
    "puddles": "DisablePuddles", "waterfoam": "DisableWaterFoam", "localexposure": "DisableLocalExposure",
    "sss": "DisableSubsurfaceScattering",
}


# TextureQuality (3 original, 2 by distance, 1 lowest) became TextureReduction, which grows like LODReduction.
REDUCTION = {2: 1, 1: 2}


def rename_quality(text):
    """`text` with its TextureQuality line (and the comment lines above it) as TextureReduction."""
    def line(match):
        return "; recorte de texturas: 0 = original, 1 = por distancia, 2 = minima tambien de cerca, 3 = ademas borrosas, 4 = casi lisas, 5 = muy lisas, 6 = colores planos\n" \
               f"TextureReduction={REDUCTION.get(int(match[1] or 0), 0)}"
    return re.sub(r"(?mi)^(?:;.*\n)*TextureQuality *= *(\d*).*$", line, text)


def convert(old):
    """INI with the choices of `old`, the text of an ini with the old key names."""
    numbers = {}
    for key, (_, value) in settings(old).items():
        digits = re.match(r"\d+", value)           # as GetPrivateProfileInt reads it
        numbers.setdefault(key.lower(), int(digits[0]) if digits else 0)
    enabled = [key for key, value in numbers.items() if 1 <= value <= 255]
    new = {name: numbers.get(key, 0) for key, name in OLD_KEYS.items()}
    new["TextureReduction"] = REDUCTION.get(numbers.get("tex-quality"), 0)
    new["LODReduction"] = max((n for n in LOD_CONSTS if f"lod-{n}" in enabled), default=0)
    new["RenderScale"] = min((n for n in SCALE_CONSTS if f"rs-{n}" in enabled), default=100)
    text = INI
    for key, value in new.items():
        text = re.sub(rf"(?m)^{key}=.*$", f"{key}={value}", text)
    return text


def stub(va, iats, entry):
    """x64 code and data at RVA `va`, called as DllMain(rcx=instance, edx=reason, r8).

    shortcut: no unwind info, no image-size check, and each site is checked on its own
    (a group can apply in part); fix these before supporting other game builds.
    """
    get_module, protect, profile_int, module_name, set_variable = iats
    code = bytearray()
    fixups, labels = [], {}

    def emit(text):
        code.extend(bytes.fromhex(text))

    def ref(opcode, target):
        """An instruction ending in a rel32 to a label (str) or an RVA (int)."""
        emit(opcode)
        code.extend(bytes(4))
        fixups.append((len(code), target))

    emit("83fa01")                          # cmp edx, DLL_PROCESS_ATTACH
    ref("0f85", entry)                      # any other reason: straight to the original
    emit("51 52 4150 53 56 57 4883ec38")    # save args and rbx, rsi, rdi; 16-byte aligned
    # ini path = the DLL's folder + INI_NAME; rcx is still hinstDLL.
    ref("488d15", "path")                   # lea rdx, [buffer]
    emit("41b8" + struct.pack("<I", PATH_CHARS).hex())  # mov r8d, PATH_CHARS
    ref("ff15", module_name)                # GetModuleFileNameW
    emit("89c0")                            # mov eax, eax: the upper half of rax is undefined
    ref("488d15", "path")                   # lea rdx, [buffer]
    labels["slash"] = len(code)
    emit("85c0")                            # test eax, eax
    ref("0f84", "name")
    emit("66837c42fe5c")                    # cmp word [rdx+rax*2-2], '\\'
    ref("0f84", "name")
    emit("ffc8")                            # dec eax
    ref("e9", "slash")
    labels["name"] = len(code)
    emit("488d3c42")                        # lea rdi, [rdx+rax*2]
    ref("488d35", INI_NAME)                    # lea rsi, [L"optisix.ini"]
    emit("b9" + struct.pack("<I", 2 * len(INI_NAME) + 2).hex() + "f3a4")  # mov ecx, n / rep movsb
    emit("31c9")                            # xor ecx, ecx
    ref("ff15", get_module)                 # GetModuleHandleW(NULL): the game's image
    emit("4889c6")                          # mov rsi, rax
    ref("488d1d", "table")                  # lea rbx, [table]
    # Record: i32 key name and i32 section name (from the record, key 0 = always), u32 site, u8 n, u8 w,
    # u8 lowest value, u8 highest - lowest, expect[n], write[w].
    # n = 0: not a site, set an environment variable; site = its name and write = its value, from the record.
    labels["next"] = len(code)
    emit("837b0800")                        # cmp dword [rbx+8], 0
    ref("0f84", "done")
    emit("8b03 85c0")                       # mov eax, [rbx] / test eax, eax
    ref("0f84", "check")
    emit("488d1403")                        # lea rdx, [rbx+rax]: key name
    emit("8b4304 488d0c03")                 # mov eax, [rbx+4] / lea rcx, [rbx+rax]: section name
    emit("4531c0")                          # xor r8d, r8d: missing = leave the effect on
    ref("4c8d0d", "path")                   # lea r9, [ini path]
    ref("ff15", profile_int)
    emit("0fb64b0e 29c8 0fb64b0f 39c8")     # apply if (unsigned)(value - lowest) <= highest - lowest
    ref("0f87", "skip")
    labels["check"] = len(code)
    emit("807b0c00")                        # cmp byte [rbx+12], 0
    ref("0f84", "variable")
    emit("8b7b08 4801f7")                   # rdi = rsi + site
    emit("0fb64b0c 31d2")                   # ecx = n, edx = 0
    labels["compare"] = len(code)
    emit("8a441310 3a0417")                 # mov al, [rbx+rdx+16] / cmp al, [rdi+rdx]
    ref("0f85", "skip")
    emit("ffc2 39ca")
    ref("0f85", "compare")
    emit("4889f9 0fb6530d 41b840000000 4c8d4c2420")    # (site, w, RWX, &old)
    ref("ff15", protect)
    emit("85c0")
    ref("0f84", "skip")
    emit("0fb6430c 0fb64b0d 488d540310 31c0")          # rdx = write bytes, ecx = w, eax = 0
    labels["copy"] = len(code)
    emit("448a0402 44880407 ffc0 39c8")                # byte loop rdx -> rdi
    ref("0f85", "copy")
    emit("4889f9 0fb6530d 448b442420 4c8d4c2420")      # (site, w, old, &old)
    ref("ff15", protect)
    labels["skip"] = len(code)
    emit("0fb6430c 0fb64b0d 4801c8 488d5c0310")        # rbx += 16 + n + w
    ref("e9", "next")
    labels["variable"] = len(code)
    emit("8b4b08 4801d9")                               # mov ecx, [rbx+8] / add rcx, rbx: name
    emit("8b5310 4801da")                               # mov edx, [rbx+16] / add rdx, rbx: value
    ref("ff15", set_variable)                           # SetEnvironmentVariableW
    ref("e9", "skip")
    labels["done"] = len(code)
    def disk_value(key):
        ref("488d0d", "Disk")                           # lea rcx, [L"Disk"]
        ref("488d15", key)                              # lea rdx, [L"key"]
        emit("41b8" + struct.pack("<I", DISK_DEFAULTS[key]).hex())         # mov r8d, default
        ref("4c8d0d", "path")                           # lea r9, [ini path]
        ref("ff15", profile_int)

    disk_value("DiskCache")
    emit("85c0")                                        # test eax, eax
    ref("0f84", "end")
    disk_value("DiskCacheMaxMB")
    emit("89c3")                                        # mov ebx, eax
    disk_value("PreloadMaxMB")
    emit("4189c0 89da")                                 # mov r8d, eax / mov edx, ebx
    ref("488d0d", "path")                               # lea rcx, [ini path]
    ref("e8", "disk")
    labels["end"] = len(code)
    emit("4883c438 5f 5e 5b 4158 5a 59")
    ref("e9", entry)                                    # original DllMain

    # Data.
    records = [(key, rva, bytes.fromhex(a), bytes.fromhex(b), values) for key, rva, a, b, values in PATCHES]
    records += [(key, name, b"", value, values) for key, name, value, values in ENVIRONMENT]
    code.extend(bytes(-len(code) % 4))
    labels["table"] = len(code)
    at = len(code) + sum(16 + len(a) + (len(b) if a else 4) for _, _, a, b, _ in records) + 16  # + terminator
    strings = bytearray()
    keys = [key for key, *_ in records if key]
    for text in dict.fromkeys([INI_NAME, *keys, "Disk", *DISK_DEFAULTS,
                               *(SECTION_OF[key] for key in keys),
                               *(text for _, *texts, _ in ENVIRONMENT for text in texts)]):
        labels[text] = at + len(strings)
        strings += (text + "\0").encode("utf-16-le")
    for key, rva, expect, write, (lowest, highest) in records:
        if not expect:
            rva, write = labels[rva] - len(code), struct.pack("<i", labels[write] - len(code))
        assert not expect or len(write) <= len(expect)
        names = [labels[text] - len(code) for text in (key, SECTION_OF[key])] if key else [0, 0]
        code.extend(struct.pack("<2iI4B", *names, rva, len(expect), len(write), lowest, highest - lowest))
        code.extend(expect + write)
    code.extend(bytes(16))
    assert len(code) == at
    code.extend(strings)
    code.extend(bytes(-len(code) % 16))
    labels["disk"] = len(code)
    code.extend(DISK_CODE)
    # Written at run time (the section is RWX, which the disk cache's own data needs too).
    for label, size in (("path", 2 * (PATH_CHARS + len(INI_NAME) + 1)),):
        labels[label] = len(code)
        code.extend(bytes(size))

    for end, target in fixups:
        to = va + labels[target] if isinstance(target, str) else target
        struct.pack_into("<i", code, end - 4, to - (va + end))
    return bytes(code)


def patch(data):
    """Returns the patched image of the unpatched DLL `data`."""
    return bink2rpf.patch(data, stub, IMPORTS, SECTION)


def main(game_dir):
    game = Path(game_dir).resolve()
    dll = game / "Bink2Scarlett.dll"
    backup = dll.with_name(dll.name + ".orig")
    exe = pefile.PE(str(game / "game_scarlett_master.exe"), fast_load=True)
    for key, rva, expect, *_ in PATCHES:
        if exe.get_data(rva, len(expect) // 2).hex() != expect:
            raise SystemExit(f"game_scarlett_master.exe differs at {rva:#x} ({key or 'rpf9'}): nothing changed")
    for value, at in [*LOD_CONSTS.values(), *SCALE_CONSTS.values(), TEX_CONST]:
        if at is not None and exe.get_data(at, 4) != struct.pack("<f", value):
            raise SystemExit(f"no {value} constant at {at:#x}: nothing changed")

    data = dll.read_bytes()
    ours = {bink2rpf.SECTION, SECTION}
    if ours & {s.Name.rstrip(b"\0") for s in pefile.PE(data=data, fast_load=True).sections}:
        if not backup.exists():
            raise SystemExit(f"{dll.name} is already patched and {backup.name} is missing: restore the game file")
        data = backup.read_bytes()
    elif backup.exists() and backup.read_bytes() != data:
        raise SystemExit(f"{backup.name} holds a different DLL: move it away first")

    ini = game / INI_NAME
    old_ini = ini.with_name(INI_NAME + ".old")
    current = ini.read_text(encoding="latin-1") if ini.exists() else None
    converting = current is not None and "[optisix]" in current.lower()
    if converting and old_ini.exists():
        raise SystemExit(f"{INI_NAME} has the old key names and {old_ini.name} already exists: move it away first")
    patched = patch(data)
    backup.write_bytes(data)
    dll.write_bytes(patched)
    if converting:
        ini.rename(old_ini)
        print(f"{INI_NAME} converted to the new key names (the old one is {old_ini.name})")
    if converting or current is None:
        ini.write_text(convert(current) if converting else INI, encoding="ascii")
    elif rename_quality(current) != current:
        ini.write_text(rename_quality(current), encoding="latin-1")
        print("TextureQuality is now TextureReduction (0 original ... 2 lowest), same effect as before")
    if "[disk]" not in ini.read_text(encoding="latin-1").lower():
        with ini.open("a", encoding="ascii") as file:
            file.write("\n" + DISK_INI)
        print("added [Disk] to the options: disk cache on")
    print(f"patched {dll} (original in {backup.name})\noptions in {ini}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(sys.argv[1])
