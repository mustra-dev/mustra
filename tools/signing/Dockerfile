# osslsigncode for tools/signing/sign.sh on a machine that does not have it
# installed. Built locally on demand and never pushed. Keys are mounted at
# run time from a temporary directory and never enter this image: the
# build context is this directory, which holds no secrets.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
    && apt-get install -y --no-install-recommends osslsigncode ca-certificates \
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["osslsigncode"]
