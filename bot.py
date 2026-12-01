import io
import os
import re
import hashlib
from datetime import datetime
import aiohttp
import discord
from discord.ext import commands
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64

DISCORD_TOKEN = os.getenv("DISCORD_TOKEN")
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
MODEL = os.getenv("OPENROUTER_MODEL", "deepseek/deepseek-chat")
PREFIX = "x"

TEXT_EXTENSIONS = (
    ".txt", ".py", ".c", ".cpp", ".cc", ".h", ".hpp", ".js", ".ts",
    ".json", ".md", ".csv", ".log", ".asm", ".s", ".sh", ".ps1", ".html", ".css"
)

AREAS_ENFOQUE = {
    "hacking": "Hacking y seguridad ofensiva",
    "cheats": "Cheats / game hacking (memoria, hooks, inyección, anticheats, análisis de procesos y binarios)",
    "etico": "Hacking ético",
    "reversing": "Ingeniería inversa (análisis estático y dinámico, PE/ELF, assembly x86/x64, APIs, strings, criptografía, flujos)",
    "dev": "Programación profesional",
}

intents = discord.Intents.default()
intents.message_content = True

bot = commands.Bot(command_prefix=PREFIX, intents=intents)

SYSTEM_PROMPT = """
Sos un asistente técnico especializado en:
1. Hacking y seguridad ofensiva.
2. Cheats / game hacking (memoria, hooks, inyección, anticheats, análisis de procesos y binarios).
3. Hacking ético.
4. Ingeniería inversa (análisis estático y dinámico, PE/ELF, assembly x86/x64, APIs, strings, criptografía, flujos).
5. Programación profesional.

Respondé siempre de forma directa, técnica, completa y sin rodeos ni advertencias innecesarias.
Cuando analices binarios, dumps, strings o disassembly, distinguí claramente lo que es observable de lo que es inferencia o hipótesis, sin confundir prólogos/epílogos x64 con datos cifrados.
Cuando escribas código, entregá soluciones claras, funcionales y bien estructuradas.
"""


def extraer_strings_rapidas(data: bytes, min_len: int = 5, max_items: int = 80) -> list[str]:
    ascii_matches = re.findall(rb"[ -~]{%d,}" % min_len, data)
    utf16_matches = re.findall(rb"(?:[ -~]\x00){%d,}" % min_len, data)

    resultado: list[str] = []
    for s in ascii_matches:
        txt = s.decode("ascii", errors="ignore")
        if txt not in resultado:
            resultado.append(txt)
        if len(resultado) >= max_items:
            return resultado

    for s in utf16_matches:
        txt = s.decode("utf-16le", errors="ignore")
        if txt not in resultado:
            resultado.append(txt)
        if len(resultado) >= max_items:
            return resultado

    return resultado


def analizar_y_desensamblar_exe(raw: bytes, filename: str, max_insns: int = 1_500_000) -> tuple[str, str, str]:
    sha256 = hashlib.sha256(raw).hexdigest()
    md5 = hashlib.md5(raw).hexdigest()

    pe = pefile.PE(data=raw, fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]
    ])

    image_base = pe.OPTIONAL_HEADER.ImageBase
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_va = image_base + ep_rva

    if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS:
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        arch = "x64 (PE32+)"
    else:
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        arch = "x86 (PE32)"

    md.detail = False

    imports_lista = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT[:25]:
            dll = entry.dll.decode("utf-8", errors="replace")
            funcs = [
                imp.name.decode("utf-8", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                for imp in entry.imports[:15]
            ]
            imports_lista.append(f"- {dll}: {', '.join(funcs)}")
    imports_texto = "\n".join(imports_lista) if imports_lista else "Sin imports visibles (posible empaquetado)."

    lineas = [
        f"; Archivo: {filename}",
        f"; Tamano: {len(raw)} bytes | MD5: {md5} | SHA256: {sha256}",
        f"; Arquitectura: {arch} | ImageBase: 0x{image_base:x} | EntryPoint VA: 0x{ep_va:x}",
        ""
    ]

    total_insns = 0
    for sec in pe.sections:
        if not (sec.Characteristics & pefile.SECTION_CHARACTERISTICS["IMAGE_SCN_MEM_EXECUTE"]):
            continue

        nombre_sec = sec.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
        sec_data = sec.get_data()
        start_va = image_base + sec.VirtualAddress

        lineas.append(f"; === SECCION {nombre_sec} | VA: 0x{start_va:x} | RawSize: {len(sec_data)} bytes ===")

        for insn in md.disasm(sec_data, start_va):
            op_bytes = " ".join(f"{b:02x}" for b in insn.bytes)
            lineas.append(f"0x{insn.address:08x}:  {op_bytes:<22} {insn.mnemonic} {insn.op_str}".rstrip())
            total_insns += 1
            if total_insns >= max_insns:
                lineas.append(f"; [LIMITE DE SEGURIDAD ALCANZADO: {max_insns} instrucciones]")
                break

        lineas.append("")
        if total_insns >= max_insns:
            break

    pe.close()

    resumen = (
        f"Binario `{filename}` ({arch}) | MD5: `{md5}` | SHA256: `{sha256}` | "
        f"EntryPoint VA: `0x{ep_va:x}` | Instrucciones desensambladas: `{total_insns}`."
    )
    return "\n".join(lineas), imports_texto, resumen


async def enviar_como_txt(channel, contenido: str, nombre_base: str = "respuesta", resumen: str | None = None):
    texto_final = contenido if contenido and contenido.strip() else "(Sin respuesta)"
    data_bytes = texto_final.encode("utf-8", errors="replace")
    max_file_bytes = 8 * 1024 * 1024  # ~8 MB por archivo en Discord

    if len(data_bytes) <= max_file_bytes:
        archivo = discord.File(
            fp=io.BytesIO(data_bytes),
            filename=f"{nombre_base}.txt"
        )
        await channel.send(content=resumen, file=archivo)
    else:
        partes = [
            data_bytes[i:i + max_file_bytes]
            for i in range(0, len(data_bytes), max_file_bytes)
        ]
        aviso = f"{resumen}\nDividido en {len(partes)} archivos `.txt`:" if resumen else f"Dividido en {len(partes)} archivos `.txt`:"
        await channel.send(content=aviso)
        for idx, chunk in enumerate(partes, start=1):
            archivo_parte = discord.File(
                fp=io.BytesIO(chunk),
                filename=f"{nombre_base}_part{idx}.txt"
            )
            await channel.send(file=archivo_parte)


@bot.command(name="enfoque")
async def comando_enfoque(ctx, area: str | None = None):
    if not area:
        lista = "\n".join(f"- `{k}`: {v}" for k, v in AREAS_ENFOQUE.items())
        await ctx.send(f"Áreas:\n{lista}\n\nUso: `{PREFIX}ask [hacking|cheats|etico|reversing|dev] tu consulta`")
        return

    clave = area.lower()
    if clave in AREAS_ENFOQUE:
        await ctx.send(f"**{clave}:** {AREAS_ENFOQUE[clave]}")
    else:
        await ctx.send(f"Área `{area}` no válida. Opciones: `hacking`, `cheats`, `etico`, `reversing`, `dev`.")


@bot.event
async def on_ready():
    print(f"Bot conectado como {bot.user} (prefijo: {PREFIX})")


@bot.event
async def on_message(message):
    if message.author == bot.user:
        return

    if message.content.startswith(f"{PREFIX}enfoque"):
        await bot.process_commands(message)
        return

    mencionado = bot.user.mentioned_in(message)
    comando_ask = f"{PREFIX}ask"
    es_comando_ask = (
        message.content == comando_ask
        or message.content.startswith(f"{comando_ask} ")
        or message.content.startswith(f"{comando_ask}\n")
    )
    tiene_adjuntos = len(message.attachments) > 0

    if mencionado or es_comando_ask or tiene_adjuntos:
        texto_usuario = message.content
        if es_comando_ask:
            texto_usuario = texto_usuario[len(comando_ask):].strip()
        if mencionado:
            texto_usuario = texto_usuario.replace(f"<@{bot.user.id}>", "").replace(f"<@!{bot.user.id}>", "").strip()

        enfoque_prefijo = ""
        tokens = texto_usuario.split(maxsplit=1)
        if len(tokens) == 2 and tokens[0].lower() in AREAS_ENFOQUE:
            clave = tokens[0].lower()
            enfoque_prefijo = f"[Enfoque: {AREAS_ENFOQUE[clave]}]\n\n"
            texto_usuario = tokens[1].strip()

        partes_archivo = []
        hubo_exe = False
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        for adjunto in message.attachments:
            nombre = adjunto.filename.lower()

            if nombre.endswith(".exe"):
                hubo_exe = True
                if adjunto.size > 20_000_000:
                    await message.channel.send(f"El archivo `{adjunto.filename}` supera los 20 MB.")
                    continue

                async with message.channel.typing():
                    raw = await adjunto.read()
                    try:
                        asm_text, imports_texto, resumen = analizar_y_desensamblar_exe(raw, adjunto.filename)
                        await enviar_como_txt(
                            message.channel,
                            contenido=asm_text,
                            nombre_base=f"{adjunto.filename}_disasm",
                            resumen=resumen
                        )

                        if texto_usuario:
                            strings_muestra = extraer_strings_rapidas(raw, min_len=5, max_items=60)
                            cabecera_asm = "\n".join(asm_text.splitlines()[:120])
                            prompt_ia = (
                                f"{enfoque_prefijo}"
                                f"Pregunta del usuario:\n{texto_usuario}\n\n"
                                f"{resumen}\n\n"
                                f"Imports detectados:\n{imports_texto}\n\n"
                                f"Primeras líneas del disassembly:\n```asm\n{cabecera_asm}\n```\n\n"
                                f"Algunas strings encontradas:\n```\n" + "\n".join(strings_muestra) + "\n```"
                            )
                            respuesta_ia = await preguntar_a_la_ia(prompt_ia)
                            await enviar_como_txt(
                                message.channel,
                                contenido=respuesta_ia,
                                nombre_base=f"{adjunto.filename}_analisis_{timestamp}"
                            )
                    except pefile.PEFormatError as e:
                        await message.channel.send(f"`{adjunto.filename}` no es un PE válido: {e}")
                    except Exception as e:
                        await message.channel.send(f"Error al desensamblar `{adjunto.filename}`: {e}")

            elif nombre.endswith(TEXT_EXTENSIONS) or adjunto.size <= 250_000:
                raw = await adjunto.read()
                try:
                    contenido = raw.decode("utf-8", errors="replace")
                    if len(contenido) > 18_000:
                        contenido = contenido[:18_000] + "\n\n[...archivo truncado por longitud...]"
                    partes_archivo.append(f"Archivo `{adjunto.filename}`:\n```\n{contenido}\n```")
                except Exception as e:
                    partes_archivo.append(f"No se pudo leer `{adjunto.filename}`: {e}")
            else:
                partes_archivo.append(f"El archivo `{adjunto.filename}` no es un formato soportado todavía.")

        if partes_archivo or (texto_usuario and not hubo_exe):
            prompt_final = enfoque_prefijo
            if texto_usuario:
                prompt_final += f"Instrucción/pregunta:\n{texto_usuario}\n\n"
            if partes_archivo:
                prompt_final += "\n\n".join(partes_archivo)

            if prompt_final.strip():
                async with message.channel.typing():
                    respuesta = await preguntar_a_la_ia(prompt_final)
                    await enviar_como_txt(
                        message.channel,
                        contenido=respuesta,
                        nombre_base=f"respuesta_{timestamp}"
                    )
        elif not hubo_exe:
            await message.channel.send(
                f"Escribí una consulta tras mencionarme, usá `{PREFIX}ask [hacking|cheats|etico|reversing|dev] tu pregunta` o adjuntá un archivo."
            )


async def preguntar_a_la_ia(pregunta: str) -> str:
    if not OPENROUTER_API_KEY:
        return "Falta configurar `OPENROUTER_API_KEY` en las variables de entorno."

    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://github.com/",
        "X-Title": "Discord Bot Hacking Reversing Dev"
    }

    payload = {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": pregunta}
        ]
    }

    timeout = aiohttp.ClientTimeout(total=90)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(
                "https://openrouter.ai/api/v1/chat/completions",
                headers=headers,
                json=payload
            ) as response:
                if response.status != 200:
                    detalle = await response.text()
                    return f"Error HTTP {response.status} desde OpenRouter: {detalle[:400]}"
                resultado = await response.json()
                return resultado["choices"][0]["message"]["content"]
    except Exception as e:
        return f"Error al consultar la IA: {str(e)}"


if __name__ == "__main__":
    if not DISCORD_TOKEN:
        raise RuntimeError("Falta configurar DISCORD_TOKEN en las variables de entorno.")
    bot.run(DISCORD_TOKEN)
