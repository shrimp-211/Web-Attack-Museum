# 攻击观测站

该页面使用独立域名的根路径。静态文件由 Nginx 直接提供，访客请求不进入 hp-core。
系统每小时从 SQLite 只读生成一个 JSON 文件，前端每 5 分钟检查一次新快照。
数据库读取遇到锁、超时或异常时保留上次快照。没有数据文件时显示不可用，不用示例数值补齐。

## 部署

在安装了 Nginx 和 systemd 的主机上，从项目根目录执行。适用于宿主机和使用默认宿主机数据卷的 hp-core 容器。
已有部署的管理端口、证据目录权限和拦截规则保持不变。请先核对本地端口 18092 是否空闲。

```bash
sudo install -d -m 755 /opt/honeypot/visitor/public
sudo install -m 644 visitor/public/{index.html,mark.svg,globe.svg,museum.js,museum.css} /opt/honeypot/visitor/public/
sudo install -m 644 hp/public_stats.py /opt/honeypot/hp/public_stats.py
sudo install -m 644 systemd/hp-public.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start hp-public.service
sudo systemctl enable --now hp-public.timer
sudo install -m 644 visitor/nginx.conf /etc/nginx/conf.d/hp-public.conf
sudo nginx -t && sudo systemctl reload nginx
curl --fail http://127.0.0.1:18092/stats.json
```

若仓库本身位于 `/opt/honeypot`，跳过向同路径复制的命令。定时器每小时第 16 分钟执行一次。
非默认数据目录可通过 systemd 覆盖服务的 `HP_DATA` 和 `ReadOnlyPaths`。
入口仅绑定回环地址。建议使用单独的 HTTPS 边缘站点，通过受控隧道转发到此入口，
或在独立静态主机上只部署上述五个静态资源和 `/var/lib/hp-public/stats.json`。
勿把管理控制台、Docker 套接字、证据目录或仓库根目录挂入站点。不要与控制台共享 Cookie 或域名。
保留主机原有蜜罐对公网 80/443 的接管，不要直接覆盖转发规则。

Nginx 样例仅放行固定静态路径的 GET/HEAD 请求，拒绝查询参数，限制请求速率、连接数和超时。
反代后的回环地址默认共享一个限流额度，部署时在受信任的边缘按真实来源限流。
如需还原来源地址，仅信任明确指定的代理地址。不要直接相信公网请求中的转发头。
保持安全响应头，关闭边缘日志中的请求参数、凭据和访问者地址采集。独立站点也需配置 TLS 和流量防护。

## 统计口径

- 使用分析器已去重的 findings，按记录生成时间计数。仅纳入中危、高危、严重三个等级和明确列出的规则。
  不含普通连接、信息级活动摘要和未知规则。一个行为可能触发多条不同规则。
- 24 小时、7 天、30 天均截至至少 15 分钟前的整点，分别按 1、6、24 小时分段。活跃时段按北京时间合并。
  来源 IP 只在数据库内去重。快照中有固定字段名和整数，不含来源地址、标识符、端口、原始请求、命令或样本。
- 配置历史保留期短于所选周期时统计值仅覆盖库内可用记录。统计不是成功入侵次数。
- 地球为装饰图。陆地区域参考 Natural Earth 数据，使用 world-atlas 2，授权声明保留在 SVG 文件中。

## 离线验证

```bash
python3 tests/test_public_local.py -v
python3 visitor/demo.py /tmp/wam-demo
```

测试在 PATH 包含 nginx 时额外检查真实本地 HTTP 响应。演示目录必须不存在，
使用独立的合成数据，页面标记为演示。请勿将演示快照复制到正式站点。
