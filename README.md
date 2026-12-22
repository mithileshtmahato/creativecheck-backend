# CreativeCheck backend

FastAPI service that does the real work behind **CreativeCheck** (video QC) and **LaunchGuard** (live URL check).
It inspects the actual video with FFprobe. The static website cannot do this by itself.

## Run locally
```bash
pip install -r requirements.txt        # also install FFmpeg so `ffprobe` is on your PATH
uvicorn app:app --port 8000
```
Serve the website folder (for example `python -m http.server 8080` in the site folder), put
`window.CC_API = "http://localhost:8000";` in the site's `config.js`, and open `creative-qc.html`.

## Deploy (Docker works on Render, Railway, Fly.io, Cloud Run)
1. Create a new web service from this folder (it has a `Dockerfile` that installs FFmpeg).
2. Set the environment variables from `.env.example` in the host's dashboard (never in code or the website).
3. Set `ALLOWED_ORIGINS` to your site address, for example `https://YOUR-USERNAME.github.io`.
4. Put the backend's public address in the website's `config.js` (`window.CC_API = "https://your-backend";`) and re-upload `config.js`.

## Google Drive access
- **Public link-shared files:** work without credentials when Google serves the file directly. Large files may show a Google quota or confirmation page; the tool then returns a clear ACCESS ERROR.
- **More reliable for link-shared files:** create a Google Cloud project, enable the *Google Drive API*, create an *API key*, and set `GOOGLE_API_KEY`.
- **Private files (OAuth):** create an *OAuth client ID* (Web application), add `GOOGLE_REDIRECT_URI` (for example `https://your-backend/api/auth/google/callback`) as an authorised redirect URI, set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, and `FRONTEND_URL`. The tool requests the read-only Drive scope and stores the token only in server memory for the session. If the website and backend are on different sites, set `COOKIE_SAMESITE=none` and use HTTPS.
- Users never type Google passwords; credentials stay in server environment variables.

## What it checks
Container (MP4 vs MOV), 1920 × 1080, H.264, 50 Mbit/s CBR (±tolerance, default 5%), 25 fps, BT.709 primaries / transfer / matrix, and a strict 200,000,000-byte size limit enforced on the server.
- Bitrate is measured from packet sizes (steady state: whole 1-second windows).
- **PASS** needs encoder evidence of CBR (x264 `rc=cbr` or `nal_hrd=cbr`) and low 1-second variation. ABR/CRF/2-pass or high variation is **FAIL**. A stream that looks constant but gives no encoder evidence is **REVIEW**. Colour properties that are not signalled in the file are **REVIEW**, never PASS.
- Files over 200 MB are rejected as FAIL; the other checks are marked "not inspected".

## Security
Only `https://drive.google.com` / `docs.google.com` links are accepted; every outgoing request is limited to Google hosts and redirects are re-checked. The URL checker used by LaunchGuard blocks private, loopback and link-local addresses and re-validates each redirect. Temporary files live in a random directory and are deleted after each request. ffprobe runs without a shell and with a timeout. Up to 2 videos are processed at once (`MAX_CONCURRENT`). Limitation: DNS-rebinding between the address check and the request is not fully eliminated; run the service in a network without access to internal addresses.

## Tests
`python test_backend.py` (after creating test videos with `make_test_videos.sh`) runs the checks used during development.
