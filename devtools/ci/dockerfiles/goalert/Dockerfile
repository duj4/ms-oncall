FROM docker.io/goalert/build-env:go1.26.3 AS build
COPY / /build/
WORKDIR /build
RUN make clean bin/build/goalert-linux-amd64

FROM docker.io/library/alpine
RUN apk --no-cache add ca-certificates
ENV GOALERT_LISTEN=:8081
EXPOSE 8081
CMD ["/usr/bin/goalert"]

COPY --from=build /build/bin/build/goalert-linux-amd64/goalert/bin/* /usr/bin/
COPY --from=build /build/bin/build/goalert-linux-amd64/goalert/licenses/go-smtp/LICENSE /usr/share/licenses/goalert/go-smtp/LICENSE
RUN /usr/bin/goalert self-test
