# Ubuntu 24.04 with what the public guide of Proven asks for.
# docker build --platform linux/amd64 -t proven-test linux
FROM ubuntu:24.04
COPY setup.sh /setup.sh
RUN bash /setup.sh container
COPY --chown=tester:tester . /home/tester/kit
USER tester
WORKDIR /home/tester
CMD ["sleep", "infinity"]
