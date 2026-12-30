"""Delivery helpers for Slack, email, and Discord."""

import logging
import re
from datetime import datetime
from email.message import EmailMessage


logger = logging.getLogger(__name__)


def send_email(config, briefing, smtp_factory):
    """Send the briefing to an email recipient when configured."""
    smtp_host = config.get("smtp_host", "")
    smtp_port = int(config.get("smtp_port", 587))
    smtp_user = config.get("smtp_user", "")
    smtp_password = config.get("smtp_password", "")
    smtp_from = config.get("smtp_from", "")
    smtp_to = config.get("smtp_to", "")

    if not all([smtp_host, smtp_from, smtp_to]):
        return

    try:
        message = EmailMessage()
        message["Subject"] = "Cybersecurity Daily Briefing"
        message["From"] = smtp_from
        message["To"] = smtp_to
        message.set_content(briefing)

        with smtp_factory(smtp_host, smtp_port) as server:
            if smtp_user and smtp_password:
                server.starttls()
                server.login(smtp_user, smtp_password)
            server.send_message(message)

        logger.info("Briefing sent to email successfully")
    except Exception as exc:
        logger.error("Error sending email: %s", exc)


def send_discord(config, briefing, post):
    """Send the briefing to Discord via webhook when configured."""
    webhook_url = config.get("discord_webhook_url", "")
    if not webhook_url:
        return

    try:
        response = post(webhook_url, json={"content": briefing[:1900]}, timeout=10)
        if response.status_code in {200, 204}:
            logger.info("Briefing sent to Discord successfully")
        else:
            logger.error("Discord error: %s - %s", response.status_code, response.text)
    except Exception as exc:
        logger.error("Error sending to Discord: %s", exc)


def send_slack(config, briefing, post, now=None):
    """Send the complete briefing with Markdown headings adapted for Slack."""
    webhook_url = config.get("slack_webhook_url", "")
    if not webhook_url:
        logger.warning(
            "No Slack webhook URL configured. Set SLACK_WEBHOOK_URL in your "
            "environment or .env file."
        )
        return

    now = now or datetime.now()

    def escape_mrkdwn(value):
        return (
            str(value)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

    def inline_mrkdwn(text):
        text = re.sub(
            r"\[([^\]]+)\]\((https?://[^)\s]+)\)",
            lambda match: f"<{match.group(2)}|{escape_mrkdwn(match.group(1))}>",
            text,
        )
        return re.sub(r"\*\*(.+?)\*\*", r"*\1*", text)

    blocks = []
    body_lines = []

    def flush_body():
        while body_lines:
            chunk = ""
            while body_lines and len(chunk) + len(body_lines[0]) + 1 <= 3000:
                line = body_lines.pop(0)
                chunk += ("\n" if chunk else "") + line
            if not chunk and body_lines:
                line = body_lines.pop(0)
                chunk = line[:3000]
                remainder = line[3000:]
                if remainder:
                    body_lines.insert(0, remainder)
            if chunk:
                blocks.append({
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": chunk},
                })

    has_title = False
    for line in briefing.splitlines():
        heading = re.match(r"^(#{1,6})\s+(.*)$", line)
        if heading:
            level, title = len(heading.group(1)), inline_mrkdwn(heading.group(2))
            if level == 1 and not has_title:
                plain_title = re.sub(r"[*_`]", "", title)
                blocks.append({
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": plain_title[:150],
                        "emoji": True,
                    },
                })
                has_title = True
                continue
            if level == 2:
                flush_body()
                blocks.extend([
                    {"type": "divider"},
                    {
                        "type": "section",
                        "text": {"type": "mrkdwn", "text": f"*{title}*"},
                    },
                ])
            else:
                body_lines.append(f"*{title}*")
            continue

        if line.startswith("> "):
            line = f"_{inline_mrkdwn(line[2:])}_"
        else:
            line = inline_mrkdwn(line)
            line = re.sub(r"^(\s*)- ", r"\1• ", line)
        body_lines.append(line)
    flush_body()

    if not has_title:
        blocks.insert(0, {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": "🛡️ Daily Security Briefing",
                "emoji": True,
            },
        })

    if len(blocks) > 50:
        logger.error("Slack briefing exceeds the 50-block limit; no partial report was sent.")
        return

    message = {
        "text": f"Daily Security Briefing — {now.strftime('%b %d, %Y')}",
        "blocks": blocks,
    }

    try:
        response = post(webhook_url, json=message, timeout=10)
        if response.status_code == 200:
            logger.info("Briefing sent to Slack successfully")
        else:
            logger.error("Slack error: %s - %s", response.status_code, response.text)
    except Exception as exc:
        logger.error("Error sending to Slack: %s", exc)
