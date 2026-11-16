# Test client: FreeRADIUS radclient, eapol_test, radsecproxy, tshark, curl and Python for the Disconnect responder.
FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    freeradius-utils tshark curl python3 jq procps ca-certificates eapoltest openssl radsecproxy && rm -rf /var/lib/apt/lists/*
