from unittest.mock import Mock, patch

import delivery


def test_unconfigured_email_and_discord_do_not_send():
    post = Mock()
    smtp = Mock()

    delivery.send_email(
        {"smtp_host": "", "smtp_from": "", "smtp_to": ""},
        "briefing",
        smtp,
    )
    delivery.send_discord(
        {"discord_webhook_url": ""},
        "briefing",
        post,
    )

    post.assert_not_called()
    smtp.assert_not_called()


def test_slack_delivery_formats_markdown_headings():
    briefing = (
        "# Cybersecurity Daily Evidence Briefing\n\n"
        "Publisher claims are unverified.\n\n"
        "## Reported Stories\n\n"
        "### 4. [OpenSSH Fix](https://example.com/openssh)\n"
        "- Confirm the affected product.\n"
    )
    response = Mock(status_code=200)
    post = Mock(return_value=response)

    delivery.send_slack(
        {"slack_webhook_url": "https://hooks.slack.test/example"},
        briefing,
        post,
    )

    payload = post.call_args.kwargs["json"]
    blocks = payload["blocks"]
    rendered = "\n".join(
        block["text"]["text"]
        for block in blocks
        if block["type"] == "section"
    )
    assert blocks[0]["type"] == "header"
    assert "*Reported Stories*" in rendered
    assert "*4. <https://example.com/openssh|OpenSSH Fix>*" in rendered
    assert "• Confirm the affected product." in rendered
    assert len(blocks) <= 50


def test_send_discord_accepts_success_status():
    response = Mock(status_code=204)
    post = Mock(return_value=response)

    with patch("delivery.logger") as logger:
        delivery.send_discord(
            {"discord_webhook_url": "https://discord.example/webhook"},
            "briefing",
            post,
        )

    assert post.call_args.kwargs["json"] == {"content": "briefing"}
    logger.info.assert_called_once()
