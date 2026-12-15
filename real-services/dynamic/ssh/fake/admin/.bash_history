ls -la
cd /srv/www
systemctl status nginx
tail -f /var/log/nginx/access.log
cd ~/projects/portal
git pull
vim .env
docker compose ps
mysqldump -u portal -p portal > ~/backup/portal-$(date +%F).sql
rsync -av ~/backup/ backup01.corp.local:/backup/admin/
ssh svc_backup@backup01.corp.local
cat ~/notes/vpn-access.txt
sudo systemctl restart portal
exit
