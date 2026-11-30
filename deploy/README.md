# Deployment notes
1. Run the app with a production server, not `flask run`: `pip install gunicorn` then
   `gunicorn -w 1 --threads 8 -b 127.0.0.1:5000 "app:create_app()"` (one worker: sessions and rate limits are in-memory).
2. Put HTTPS in front with `deploy/Caddyfile` (or nginx + certbot).
3. Back up `veritrust.db` AND `veritrust_keys.json` (0600); losing the keys makes stored documents unreadable.
4. Store the audit head hash (Admin > Verify hash chain) somewhere outside the server regularly.
