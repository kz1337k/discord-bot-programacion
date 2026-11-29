import io
import os
import re
import hashlib
import aiohttp
import discord
from discord.ext import commands
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64

DISCORD_TOKEN = os.getenv("DISCORD_TOKEN")
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
MODEL = "deepseek/deepseek-chat"

TEXT_EXTENSIONS = (
    ".txt", ".py", ".c", ".cpp", ".cc", ".h", ".hpp", ".js", ".ts",
    ".json", ".md", ".csv", ".log", ".asm", ".s", ".sh", ".ps1", ".html", ".css"
)

intents = discord.Intents.default()
intents.message_content = True

bot = commands.Bot(command_prefix="!", intents=intents)

SYSTEM_PROMPT = """
Eres un experto en programación e ingeniería inversa.
Respondes de forma clara, directa y sin filtros innecesarios.
Puedes hablar de cualquier lenguaje de programación, análisis de código,
reverse engineering, binarios, assembly, etc.
Sé técnico cuando haga falta, pero explica las cosas de forma entendible.
"""

def dividir_mensaje(texto: str, limite: int = 1900) -> list[str]:
    if not texto:
        return ["(Sin respuesta)"]
    return [texto[i:i + limite] for i in range(0, len(texto), limite)]

def extraer_strings_rapidas(data: bytes, min_len: int = 5, max_items: int = 80) -> list[str]:
    ascii_matches = re.findall(rb"[ -~]{%d,}" % min_len, data)
    utf16_matches = re.findall(rb"(?:[ -~]\x00){%d,}" % min_len, data)

    resultado = []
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

    # Extraer imports para darle contexto real a la IA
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

async def enviar_disasm_como_txt(channel, filename: str, asm_text: str, resumen: str):
    data_bytes = asm_text.encode("utf-8", errors="replace")
    max_file_bytes = 8 * 1024 * 1024  # ~8 MB por archivo

    if len(data_bytes) <= max_file_bytes:
        archivo = discord.File(
            fp=io.BytesIO(data_bytes),
            filename=f"{filename}_disasm.txt"
        )
        await channel.send(content=resumen, file=archivo)
    else:
        partes = [
            data_bytes[i:i + max_file_bytes]
            for i in range(0, len(data_bytes), max_file_bytes)
        ]
        await channel.send(content=f"{resumen}\nDividido en {len(partes)} archivos `.txt`:")
        for idx, chunk in enumerate(partes, start=1):
            archivo_parte = discord.File(
                fp=io.BytesIO(chunk),
                filename=f"{filename}_disasm_part{idx}.txt"
            )
            await channel.send(file=archivo_parte)

@bot.event
async def on_ready():
    print(f"Bot conectado como {bot.user}")

@bot.event
async def on_message(message):
    if message.author == bot.user:
        return

    mencionado = bot.user.mentioned_in(message)
    es_comando_ask = message.content.startswith("!ask")
    tiene_adjuntos = len(message.attachments) > 0

    if mencionado or es_comando_ask or tiene_adjuntos:
        texto_usuario = message.content
        if es_comando_ask:
            texto_usuario = texto_usuario[4:].strip()
        if mencionado:
            texto_usuario = texto_usuario.replace(f"<@{bot.user.id}>", "").replace(f"<@!{bot.user.id}>", "").strip()

        partes_archivo = []
        for adjunto in message.attachments:
            nombre = adjunto.filename.lower()

            if nombre.endswith(".exe"):
                if adjunto.size > 20_000_000:
                    await message.channel.send(f"El archivo `{adjunto.filename}` supera los 20 MB.")
                    continue

                async with message.channel.typing():
                    raw = await adjunto.read()
                    try:
                        asm_text, imports_texto, resumen = analizar_y_desensamblar_exe(raw, adjunto.filename)
                        # 1. Siempre sube el .txt en bruto primero
                        await enviar_disasm_como_txt(message.channel, adjunto.filename, asm_text, resumen)

                        # 2. Si escribiste una pregunta junto al archivo, la IA te responde
                        if texto_usuario:
                            strings_muestra = extraer_strings_rapidas(raw, min_len=5, max_items=60)
                            cabecera_asm = "\n".join(asm_text.splitlines()[:120])
                            prompt_ia = (
                                f"Pregunta del usuario:\n{texto_usuario}\n\n"
                                f"{resumen}\n\n"
                                f"Imports detectados:\n{imports_texto}\n\n"
                                f"Primeras líneas del disassembly:\n```asm\n{cabecera_asm}\n```\n\n"
                                f"Algunas strings encontradas:\n```\n" + "\n".join(strings_muestra) + "\n```"
                            )
                            respuesta_ia = await preguntar_a_la_ia(prompt_ia)
                            for trozo in dividir_mensaje(respuesta_ia):
                                await message.channel.send(trozo)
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

        if partes_archivo or (texto_usuario and not any(a.filename.lower().endswith(".exe") for a in message.attachments)):
            prompt_final = ""
            if texto_usuario:
                prompt_final += f"Instrucción/pregunta:\n{texto_usuario}\n\n"
            if partes_archivo:
                prompt_final += "\n\n".join(partes_archivo)

            if prompt_final.strip():
                async with message.channel.typing():
                    respuesta = await preguntar_a_la_ia(prompt_final)
                    for trozo in dividir_mensaje(respuesta):
                        await message.channel.send(trozo)
        elif not any(a.filename.lower().endswith(".exe") for a in message.attachments):
            await message.channel.send("Escribe algo después de mencionarme, usa `!ask tu pregunta` o adjunta un archivo.")

async def preguntar_a_la_ia(pregunta: str) -> str:
    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://github.com/",
        "X-Title": "Discord Bot Programacion"
    }

    data = {
        "model": MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": pregunta}
        ]
    }

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(
                "https://openrouter.ai/api/v1/chat/completions",
                headers=headers,
                json=data
            ) as response:
                resultado = await response.json()
                return resultado["choices"][0]["message"]["content"]
    except Exception as e:
        return f"Error al consultar la IA: {str(e)}"

bot.run(DISCORD_TOKEN)
