#!/usr/bin/env bash
# Runs the EU DSS demo webapp (6.3) in Docker, trusting pdftest's fixed test
# root, and validates what pdfun writes against it (verify.TestEUDSS).
#
#   scripts/eu-dss.sh up     build the image if needed, start the container
#   scripts/eu-dss.sh test   run TestEUDSS against it (keeps files in $PDFUN_DSS_OUT if set)
#   scripts/eu-dss.sh down   remove the container
#
# The image is built from pdfsign's testfiles/dss/Dockerfile.dss; it clones
# esig/dss-demonstrations 6.3 and builds it with Maven. The container listens
# on 127.0.0.1 only. It cannot reach the test PKI's services on the host, so
# DSS can only validate from the material in the files.
set -euo pipefail
cd "$(dirname "$0")/.."

name=pdfun-dss
image=pdfun-dss:6.3
port=${PDFUN_DSS_PORT:-18080}
url="http://127.0.0.1:${port}/services/rest/validation/validateSignature"
classes=/app/dss-demonstrations/dss-demo-webapp/target/classes

up() {
	if ! docker image inspect "$image" >/dev/null 2>&1; then
		ctx=$(mktemp -d)
		cp "$(go list -m -f '{{.Dir}}' github.com/digitorus/pdfsign)/testfiles/dss/Dockerfile.dss" "$ctx/Dockerfile"
		docker build -t "$image" "$ctx"
		rm -rf "$ctx"
	fi
	trust=$(mktemp -d)
	docker run --rm -v "$trust":/w -v "$PWD/internal/pdftest/testdata":/in:ro "$image" \
		keytool -importcert -noprompt -alias pdfun-root -file /in/fixed-root.pem \
		-keystore /w/pdfun-trust.p12 -storetype PKCS12 -storepass pdfun-test >/dev/null
	docker rm -f "$name" >/dev/null 2>&1 || true
	docker run -d --name "$name" -p "127.0.0.1:${port}:8080" \
		-e TRUSTED_SOURCE_KEYSTORE_TYPE=PKCS12 \
		-e TRUSTED_SOURCE_KEYSTORE_FILENAME=pdfun-trust.p12 \
		-e TRUSTED_SOURCE_KEYSTORE_PASSWORD=pdfun-test \
		-v "$trust/pdfun-trust.p12:$classes/pdfun-trust.p12:ro" "$image" >/dev/null
	for _ in $(seq 1 60); do
		if docker logs "$name" 2>&1 | grep -q 'Started DssDemoApplication'; then
			echo "DSS up: $url"
			return
		fi
		sleep 3
	done
	echo "DSS did not start; see: docker logs $name" >&2
	exit 1
}

case "${1:-}" in
up) up ;;
test) PDFUN_DSS_URL="$url" go test ./verify -run TestEUDSS -count=1 -v -timeout 15m ;;
down) docker rm -f "$name" >/dev/null && echo "DSS removed" ;;
*)
	echo "usage: $0 up|test|down" >&2
	exit 2
	;;
esac
