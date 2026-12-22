FROM devlikeapro/waha:chrome-2026.11.1@sha256:f07838f2fc0f48982329d339117887d004555c0860dc1d2dc01cfe79e00a9323
# whatsapp-web.js pins the build by intercepting the page's request for web.whatsapp.com, but after login
# WhatsApp Web's service worker serves that request itself, so the pin lapsed to the latest build.
# Make the page bypass the service worker; the build fails if the anchor line ever moves.
RUN f=/app/node_modules/whatsapp-web.js/src/Client.js \
 && grep -q 'await this.pupPage.setRequestInterception(true);' $f \
 && sed -i 's/await this.pupPage.setRequestInterception(true);/await this.pupPage.setBypassServiceWorker(true);\n            &/' $f \
 && grep -q 'setBypassServiceWorker(true)' $f
# msg.downloadMedia() can hang forever inside Chrome, triggering Puppeteer's 5-min protocolTimeout and a WAHA restart.
# Race it against a 25s timeout so resolveMediaBlob returns null cleanly instead of crashing the browser.
RUN f=/app/node_modules/whatsapp-web.js/src/util/Injected/Utils.js \
 && node -e "const fs=require('fs'),f=process.argv[1];let s=fs.readFileSync(f,'utf8');const o='await msg.downloadMedia({\n            downloadEvenIfExpensive: true,\n            rmrReason: 1,\n            isUserInitiated: true,\n        });';if(!s.includes(o))process.exit(1);fs.writeFileSync(f,s.replace(o,'await Promise.race([msg.downloadMedia({downloadEvenIfExpensive:true,rmrReason:1,isUserInitiated:true}),new Promise(r=>setTimeout(r,25000))]);'));" "$f" \
 && grep -q 'Promise.race(\[msg.downloadMedia' "$f"
# Optional: pin the WhatsApp Web build into the image (no host script or mounted file), e.g. for tachles v2:
#   docker build --build-arg WA_WEB_VERSION=2.3000.x --build-arg WA_WEB_SHA256=<sha256 of that page> waha
# The page runs inside the logged-in session, so it must match the checksum.
# Then run it with WAHA_WEBJS_CACHE_TYPE=local and WAHA_WEBJS_WEB_VERSION=<the same version>. Without it,
# scripts/pin-webversion.sh and the mount in docker-compose.yml do the same (drop that webcache mount when building
# with WA_WEB_VERSION: a missing host file would hide the page baked into the image).
ARG WA_WEB_VERSION=
ARG WA_WEB_SHA256=
RUN [ -z "$WA_WEB_VERSION" ] || node -e "const [url, out, sum] = process.argv.slice(1); fetch(url).then(r => r.ok ? r.arrayBuffer() : Promise.reject(r.status)).then(b => { const t = Buffer.from(b); \
      if (require('crypto').createHash('sha256').update(t).digest('hex') !== sum) throw new Error('WhatsApp Web page checksum mismatch'); require('fs').writeFileSync(out, t); })" \
      "https://raw.githubusercontent.com/wppconnect-team/wa-version/main/html/$WA_WEB_VERSION.html" "/app/dist/core/engines/webjs/$WA_WEB_VERSION.html" "$WA_WEB_SHA256"
