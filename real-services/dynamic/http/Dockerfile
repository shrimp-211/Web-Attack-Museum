FROM nginx:1.25-alpine
RUN rm -f /etc/nginx/conf.d/default.conf /usr/share/nginx/html/index.html
COPY default.conf /etc/nginx/conf.d/default.conf
COPY index.html /usr/share/nginx/html/index.html
EXPOSE 80
