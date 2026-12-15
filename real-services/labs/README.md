# 靶场式蜜罐与历史清单

## 当前场景：Harbor Notes

`hp/sim/v3site.py` 是 18089 端口的进程内模拟站，不是 Lumen。`/review` 展示一次文档发布复核：查看两次构建的清单、查找草稿、查看 `/api/exports/47` 的模拟状态、选择发布策略。所有结果来自固定样例；不会真的发布、导出、读取文件或执行命令。

同一模拟站还提供合成练习靶场：`/range` 首页、`/range/login`（合成登录注入）、`/range/ping`（合成命令分隔符）和 `/range/file`（合成路径穿越）。命中合成标记时只返回固定假 flag 与固定假 `passwd` 样例，不访问数据库、不执行命令、不读取真实文件。所有输入字段、`body_b64` 和原始 HTTP 请求均由 `DECEPTION` / `PROBE` 事件全量保留。

`/review` 路径仅接受 GET 和 HEAD，其他方法返回 405；`/range` 页面支持 GET/HEAD，提交接口支持 POST 并记录输入。未匹配的路径返回 404。后台事件可按 `protocol=harbor-notes`（复核场景）与 `protocol=harbor-range`（练习靶场）筛选；事件保留原始 URL、请求头与正文。

## 历史靶场已停用

`backends.json` 是 18080–18088 的历史清单，不是生产路由表。不要把它覆盖到运行配置。`deploy.sh` 只调用只读核查工具，不创建网络、不拉镜像、不操作容器。默认不访问 Docker。

从项目根目录执行：

```bash
python3 -I -B real-services/labs/verify.py
python3 -I -B real-services/labs/verify.py --config config/dyn_backends.template.json
```

可选 `--docker` 仅检查当前 Docker 上下文的容器名称、镜像和网络（含已停止容器）。失败返回非零，不会自动修复或删除任何东西。检查不能识别所有自定义镜像，不能替代主机实际状态核实。

`merge_backends.py` 默认只做 dry-run。显式 `--apply` 会备份配置并在 `_lab_inventory` 下存档，不增加运行路由。检测到现有实验室路由、历史镜像或 `hp-labs` 网络则拒绝。运行时 `hp/labpolicy.py` 也会阻止匹配的旧定义被按需启动、常驻或通过目录部署；不会停止以前已启动的容器。
