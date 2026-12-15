FROM coredns/coredns:1.11.1
COPY Corefile /etc/coredns/Corefile
EXPOSE 53/tcp
ENTRYPOINT ["/coredns", "-conf", "/etc/coredns/Corefile"]
