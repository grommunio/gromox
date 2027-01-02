[Unit]
Description=Gromox mail spooler
Documentation=man:delivery(8gx)
Requires=gromox-delivery-queue.service
After=mariadb.service mysql.service
# Reverse order at shutdown: finish deliveries while the store still answers
After=gromox-http.service gromox-istore.service

[Service]
Type=simple
ExecStart=@libexecdir@/gromox/delivery
ExecReload=/bin/kill -HUP $MAINPID
ProtectSystem=yes

[Install]
WantedBy=multi-user.target
