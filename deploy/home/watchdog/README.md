# 外部看门狗（家里的机器）

每分钟从 JP 之外探测线上站点，连续 3 分钟失败发一封「故障」邮件，恢复后发一封「恢复」邮件。
用本机的 Postfix 容器（127.0.0.1:2525）发信，不依赖 JP 上的任何组件。

安装位置：`~/code/apps/watchdog/`，由 jian 用户的 crontab 每分钟运行：

    * * * * * /usr/bin/python3 /home/jian/code/apps/watchdog/watchdog.py >> /home/jian/code/apps/watchdog/watchdog.log 2>&1

收件人不进仓库，写在 `~/.config/jus-watchdog/mail_to`（一行一个地址）。验证发信：

    python3 ~/code/apps/watchdog/watchdog.py --test-mail
