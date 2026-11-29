import logging
import os
import re
from urllib.parse import urlparse

from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, ContextTypes, filters

logging.basicConfig(
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)

BOT_TOKEN = os.getenv("BOT_TOKEN")

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>()]+")
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "rebrand.ly"
}
SUSPICIOUS_PHRASES = [
    "срочно", "немедленно", "подтвердите аккаунт", "вы выиграли",
    "получите приз", "переведите деньги", "код из смс", "код подтверждения",
    "пароль", "данные карты", "ваш аккаунт заблокирован",
    "urgent", "verify your account", "you won", "send the code",
    "password", "bank details", "account suspended"
]

def extract_urls(text: str) -> list[str]:
    return URL_RE.findall(text or "")

def get_domain(url: str) -> str:
    candidate = url if "://" in url else "http://" + url
    try:
        return (urlparse(candidate).hostname or "").lower().strip(".")
    except ValueError:
        return ""

def analyze_message(text: str) -> str:
    urls = extract_urls(text)
    lower = (text or "").lower()
    flags = []

    matched = [phrase for phrase in SUSPICIOUS_PHRASES if phrase in lower]
    if matched:
        flags.append("Есть фразы, часто встречающиеся в мошеннических сообщениях.")

    domains = []
    for url in urls:
        domain = get_domain(url)
        if domain:
            domains.append(domain)
            if domain in SHORTENERS:
                flags.append(f"Обнаружена сокращённая ссылка: {domain}. Её конечный адрес не проверен.")

    if not urls and not flags:
        return (
            "Явных признаков из базового списка не найдено. Это не доказывает, "
            "что отправитель безопасен."
        )

    result = []
    if domains:
        result.append("Найденные домены: " + ", ".join(dict.fromkeys(domains)))
    if flags:
        result.extend("• " + flag for flag in dict.fromkeys(flags))
    else:
        result.append("Ссылки найдены, но их безопасность этим ботом не подтверждена.")

    result.append(
        "Не открывай неожиданные ссылки, не сообщай коды входа, пароли и данные карты. "
        "Бот не открывает ссылки и не собирает скрытые персональные данные."
    )
    return "\n".join(result)

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "Привет! Я OSINT Scanner — помощник для проверки подозрительных сообщений и ссылок.\n\n"
        "Отправь текст сообщения или ссылку, и я отмечу простые признаки риска.\n"
        "Я не взламываю аккаунты, не раскрываю закрытые данные и не устанавливаю "
        "личность человека по совпадению никнеймов.\n\n"
        "Команды: /help"
    )

async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "Как пользоваться:\n"
        "1. Перешли подозрительное сообщение или скопируй его текст.\n"
        "2. Я проверю текст на распространённые признаки мошенничества.\n"
        "3. Если есть ссылки, покажу найденные домены.\n\n"
        "Важно: анализ предварительный. Не отправляй мне пароли, коды из SMS, "
        "платёжные данные или чужую личную переписку без разрешения."
    )

async def analyze(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    text = update.message.text or update.message.caption or ""
    if not text.strip():
        await update.message.reply_text("Пришли текст сообщения или ссылку.")
        return
    await update.message.reply_text(analyze_message(text))

def main() -> None:
    if not BOT_TOKEN:
        raise RuntimeError("Не задан BOT_TOKEN. Добавь токен в переменные окружения.")
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(MessageHandler(filters.TEXT | filters.Caption, analyze))
    logger.info("OSINT Scanner запущен")
    app.run_polling()

if __name__ == "__main__":
    main()
