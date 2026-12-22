#!/bin/bash
# Copy rotated logs to the write-once S3 archive, with a SHA-256 for each file.
set -euo pipefail
source /etc/honeytrail/infra
DONE=/var/lib/honeytrail-stats/archived.txt
touch $DONE
for f in /var/log/honeytrail/events.jsonl-*.gz /var/log/nginx/honeytrail_access.jsonl-*.gz \
         /var/log/honeytrail-ssh/ssh.jsonl-*.gz; do
  [ -f "$f" ] || continue
  grep -qxF "$f" $DONE && continue
  sum=$(sha256sum "$f" | cut -d' ' -f1)
  host=$(hostname -s)
  aws s3 cp --region "$HT_REGION" --only-show-errors "$f" \
    "s3://$HT_ARCHIVE_BUCKET/logs/$host/$(basename "$f")" --metadata sha256=$sum
  echo "$(basename "$f") $sum" | aws s3 cp --region "$HT_REGION" --only-show-errors - \
    "s3://$HT_ARCHIVE_BUCKET/logs/$host/$(basename "$f").sha256"
  echo "$f" >> $DONE
done
