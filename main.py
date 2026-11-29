import asyncio
import logging
import os
import re
from urllib.parse import urlparse

from telegram import Update
from telegram.ext import (
    Application,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

logging.basicConfig(
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    level=logging.INFO,
)
logger = logging.getLogger(__name__)

BOT_TOKEN = os.getenv("BOT_TOKEN")
WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET")
RENDER_EXTERNAL_HOSTNAME = os.getenv("RENDER_EXTERNAL_HOSTNAME")
PORT = int(os.getenv("PORT", "10000"))
WEBHOOK_PATH = "telegram-webhook"

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>()]+")
USERNAME_RE = re.compile(r"^@?([A-Za-z0-9_]{5,32})$")
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "rebrand.ly",
}
SUSPICIOUS_PHRASES = [
    "срочно", "немедленно", "подтвердите аккаунт", "вы выиграли",
    "получите приз", "переведите деньги", "код из смс", "код подтверждения",
    "пароль", "данные карты", "ваш аккаунт заблокирован",
    "urgent", "verify your account", "you won", "send the code",
    "password", "bank details", "account suspended",
]


def extract_urls(text: str) -> list[str]:
    return URL_RE.findall(text or "")


def get_domain(url: str) -> str:
    candidate = url if "://" in url else "http://" + url
    try:
        return (urlparse(candidate).hostname or "").lower().strip(".")
    except ValueError:
        return ""



def analyze_username(value: str) -> str | None:
    """Return a safe response for a Telegram username, or None if it is not one."""
    match = USERNAME_RE.fullmatch((value or "").strip())
    if not match:
        return None

    username = match.group(1)
    profile_url = f"https://t.me/{username}"
    return (
        f"Проверка Telegram-имени: @{username}\\n\\n"
        f"Публичная ссылка профиля: {profile_url}\\n\\n"
        "Важно: Telegram Bot API не позволяет получить полный профиль "
        "произвольного человека только по @username. Поэтому я не могу "
        "достоверно показать его личные данные или определить его аккаунты "
        "в других соцсетях. Совпадение ника на разных сайтах не доказывает, "
        "что это один и тот же человек.\\n\\n"
        "Перед общением проверь сам профиль в Telegram: дату и контекст "
        "сообщения, общие группы, историю общения и наличие подозрительных "
        "просьб. Не отправляй коды входа, пароли и платёжные данные."
    )


def analyze_message(text: str) -> str:
    urls = extract_urls(text)
    lower = (text or "").lower()
    flags = []

    if any(phrase in lower for phrase in SUSPICIOUS_PHRASES):
        flags.append(
            "Есть фразы, часто встречающиеся в мошеннических сообщениях."
        )

    domains = []
    for url in urls:
        domain = get_domain(url)
        if domain:
            domains.append(domain)
            if domain in SHORTENERS:
                flags.append(
                    f"Обнаружена сокращённая ссылка: {domain}. "
                    "Её конечный адрес не проверен."
                )

    if not urls and not flags:
        return (
            "Явных признаков из базового списка не найдено. "
            "Это не доказывает, что отправитель безопасен."
        )

    result = []
    if domains:
        result.append("Найденные домены: " + ", ".join(dict.fromkeys(domains)))
    if flags:
        result.extend("• " + flag for flag in dict.fromkeys(flags))
    else:
        result.append(
            "Ссылки найдены, но их безопасность этим ботом не подтверждена."
        )

    result.append(
        "Не открывай неожиданные ссылки, не сообщай коды входа, пароли "
        "и данные карты. Бот не открывает ссылки и не собирает скрытые "
        "персональные данные."
    )
    return "\n".join(result)


async def start(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    await update.message.reply_text(
        "Привет! Я Spy bot — помощник для предварительной проверки "
        "подозрительных сообщений и ссылок.\n\n"
        "Отправь текст сообщения или ссылку, и я отмечу простые признаки риска.\n"
        "Я не взламываю аккаунты, не раскрываю закрытые данные и не устанавливаю "
        "личность человека по совпадению никнеймов.\n\n"
        "Команды: /help"
    )


async def help_command(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    await update.message.reply_text(
        "Как пользоваться:\n"
        "1. Перешли подозрительное сообщение или скопируй его текст.\n"
        "2. Я проверю текст на распространённые признаки мошенничества.\n"
        "3. Если есть ссылки, покажу найденные домены.\n\n"
        "Важно: анализ предварительный. Не отправляй пароли, коды из SMS, "
        "платёжные данные или чужую личную переписку без разрешения."
    )


async def analyze(
    update: Update, context: ContextTypes.DEFAULT_TYPE
) -> None:
    message = update.effective_message
    if message is None:
        return
    text = message.text or message.caption or ""
    if not text.strip():
        await message.reply_text("Пришли текст сообщения или ссылку.")
        return
    username_result = analyze_username(text.strip())
    if username_result:
        await message.reply_text(username_result, disable_web_page_preview=True)
        return
    await message.reply_text(analyze_message(text))


def main() -> None:
    missing = [
        name for name, value in (
            ("BOT_TOKEN", BOT_TOKEN),
            ("WEBHOOK_SECRET", WEBHOOK_SECRET),
            ("RENDER_EXTERNAL_HOSTNAME", RENDER_EXTERNAL_HOSTNAME),
        )
        if not value
    ]
    if missing:
        raise RuntimeError(
            "Не заданы обязательные переменные окружения: "
            + ", ".join(missing)
        )

    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(
        MessageHandler(filters.TEXT | filters.CAPTION, analyze)
    )

    webhook_url = (
        f"https://{RENDER_EXTERNAL_HOSTNAME}/{WEBHOOK_PATH}"
    )

    # Python 3.14 no longer implicitly creates a current event loop
    # for the main thread. PTB 21.x run_webhook expects one to exist.
    try:
        asyncio.get_event_loop()
    except RuntimeError:
        asyncio.set_event_loop(asyncio.new_event_loop())

    logger.info("Запускаю Spy bot через Telegram webhook")
    app.run_webhook(
        listen="0.0.0.0",
        port=PORT,
        url_path=WEBHOOK_PATH,
        webhook_url=webhook_url,
        secret_token=WEBHOOK_SECRET,
        bootstrap_retries=-1,
        allowed_updates=Update.ALL_TYPES,
        drop_pending_updates=False,
    )


if __name__ == "__main__":
    main()
