# `$steal` — image → server emoji

Prefix-only command that turns an image into a **server emoji**.

## Usage

```
$steal [name]
$stealemoji [name]
```

- **Reply** to a message that contains an image (attachment, embed image/thumbnail, custom emoji, or an image link), then run `$steal`.
- Or attach / embed / link the image in the same message.
- A custom emoji mentioned in the message (`<:name:id>` / `<a:name:id>`) is downloaded from Discord's CDN.
- `[name]` is optional; without it the attachment / emoji name is used.

## Permissions

- **You:** Manage Expressions (`ManageGuildExpressions`).
- **Bot:** Manage Expressions in the server.
- Per-user cooldown: 10 seconds.

## Limits

- Discord's emoji limit: **256 KB** per emoji.
- Accepted formats: PNG, JPEG, GIF (animated), WebP — verified from the file's magic bytes, never from the URL.
- Name: lowercased, `a-z0-9_`, 2–32 characters, automatically de-duplicated (`name_2`, `name_3`, …).
- If the server is at its emoji limit, Discord's error is surfaced ("delete an emoji first").

## Security

- Remote images are fetched over **HTTPS only**, through the Integration Hub's SSRF guards:
  - private / loopback / link-local / reserved IPs and cloud-metadata hosts are blocked,
  - DNS is resolved once and the validated address is pinned to the socket (no rebinding),
  - at most two re-validated redirects, an 8 s timeout and a hard 256 KB cap.
- SVG and other non-raster payloads are rejected.
- Every created emoji carries an audit-log reason naming the member who ran the command.
