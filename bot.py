import discord
from discord.ext import commands
import aiohttp
import os

# ============================================
# CONFIGURACIÓN (no toques nada de aquí todavía)
# ============================================

DISCORD_TOKEN = os.getenv("DISCORD_TOKEN")          # El token de tu bot
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")  # Tu clave de OpenRouter

# Modelo open-source que vamos a usar (muy bueno en programación)
MODEL = "deepseek/deepseek-chat"   # Puedes cambiarlo después si quieres

# ============================================
# CÓDIGO DEL BOT (no hace falta que lo entiendas todo)
# ============================================

intents = discord.Intents.default()
intents.message_content = True

bot = commands.Bot(command_prefix="!", intents=intents)

# Esto es el "cerebro" del bot. Le dice cómo tiene que comportarse.
SYSTEM_PROMPT = """
Eres un experto en programación e ingeniería inversa. 
Respondes de forma clara, directa y sin filtros innecesarios.
Puedes hablar de cualquier lenguaje de programación, análisis de código, 
reverse engineering, binarios, assembly, etc.
Sé técnico cuando haga falta, pero explica las cosas de forma entendible.
"""

@bot.event
async def on_ready():
    print(f"Bot conectado como {bot.user}")

@bot.event
async def on_message(message):
    # Ignora los mensajes del propio bot
    if message.author == bot.user:
        return

    # Solo responde si lo mencionan o si el mensaje empieza con !ask
    if bot.user.mentioned_in(message) or message.content.startswith("!ask"):
        
        # Saca el texto que escribió el usuario
        if message.content.startswith("!ask"):
            user_message = message.content[5:].strip()
        else:
            user_message = message.content.replace(f"<@{bot.user.id}>", "").strip()

        if not user_message:
            await message.channel.send("Escribe algo después de mencionarme o usa `!ask tu pregunta`")
            return

        # Muestra que está pensando
        async with message.channel.typing():
            respuesta = await preguntar_a_la_ia(user_message)
            await message.channel.send(respuesta)

    await bot.process_commands(message)

async def preguntar_a_la_ia(pregunta):
    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://github.com/",  # Requerido por OpenRouter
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

# Arranca el bot
bot.run(DISCORD_TOKEN)
