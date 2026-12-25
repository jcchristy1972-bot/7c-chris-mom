# Chris Mom & Chris Child — 7 Cousins Secret Portal

A festive, **zero-knowledge** Chris Mom & Chris Child portal built for 7 cousins (works for 3–20).
You draw names on **physical paper slips** together, then each cousin opens their own **PIN-locked portal** to select their Chris Child, see tasks from their secret Chris Mom, and drop secret tasks for their Chris Child.

**Even the host/organizer cannot see who picked whom, who sent which task, or what any task says** — not in the UI, not in the server logs, and not even by opening the database.

---

## How the game works

1. **Shuffle & pick on paper** — Draw your Chris Child slips in real life.
2. **Create the circle** — Enter all 7 cousins' names once and share the link (or WhatsApp button) with everyone.
3. **Each cousin sets a 4-digit PIN & optional photo** — Tapping their name lets them upload their picture (auto-cropped & compressed right on their phone) and creates their private encrypted portal.
4. **Optional Fingerprint / Face ID unlock** — Inside their portal on a phone, cousins can turn on **Fingerprint / Face ID** (WebAuthn platform authenticator) for 1-tap unlocks next time, with their 4-digit PIN always available as fallback.
5. **Select your Chris Child & start** — Inside their portal, each cousin selects the name they drew from the paper slip. It is encrypted with **only their own key**.
6. **Play inside the same portal** — Two clean tabs:
   - **Tasks For Me** — View tasks dropped by your secret Chris Mom and tap **Mark as Done** with an optional secret reply note.
   - **My Chris Child** — Both the child's name and photo stay hidden behind a **Show/Hide** shield. Send secret tasks (with optional Day tags & quick ideas) and track whether they are **Pending** or **Done ✓** with your child's reply note!

---

## Why even the host cannot peek

- **PIN stays on your phone:** Derived with `PBKDF2-SHA256` (250,000 iterations) + `HKDF-SHA256` into separate `authKey` and `wrapKey`. Your `wrapKey` never leaves your browser.
- **Child pick is private:** Your selected Chris Child is hybrid-encrypted (`RSA-OAEP` + `AES-256-GCM`) with *only your own* public key.
- **Blind anonymous task box:** Tasks are hybrid-encrypted with *only the child's* public key, stored in one shuffled box with **no `senderId`, no `recipientId`, and no timestamp**.
- **Private completion notes:** Each task carries a random per-task `AES-256-GCM` key and a hashed completion token so only that child can mark it done and only their Chris Mom can read the reply note.

---

## Run locally

Requires only **Python 3** (zero `npm` or `pip install` needed):

```bash
python server.py
```

Open `http://localhost:8000` in your browser.
*(Web Crypto requires `https://` or `http://localhost`.)*

---

## Deploy online

### Option 1: Vercel (free HTTPS)
1. Push this folder to a GitHub repository.
2. Import it at [vercel.com](https://vercel.com) → **Add New → Project**.
3. Go to **Storage → Create Database → Upstash Redis** (free tier) and connect it to your project so `KV_REST_API_URL` and `KV_REST_API_TOKEN` are set automatically (keeps all portals & tasks persistent!).
4. Redeploy if prompted and share the `https://...vercel.app` URL.

### Option 2: Render (free HTTPS web service)
1. Push this folder to a GitHub repository.
2. Create a Web Service / Blueprint at [render.com](https://render.com) (`render.yaml` is already included, start command `python server.py`).
3. Add `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` from a free [upstash.com](https://upstash.com) Redis database so data persists across free-tier restarts.
