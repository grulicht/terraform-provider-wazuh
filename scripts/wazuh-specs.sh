#!/bin/bash
# Downloads the Wazuh server API specification (api/api/spec/spec.yaml) of
# each given version into a directory, as spec-v<version>.yaml.
# Usage: scripts/wazuh-specs.sh <dir> <version>...
set -euo pipefail
dir="$1"
shift
mkdir -p "${dir}"
for v in "$@"; do
  v="${v#v}"
  f="${dir}/spec-v${v}.yaml"
  [ -s "${f}" ] && continue
  curl -sSfL --retry 3 -o "${f}" "https://raw.githubusercontent.com/wazuh/wazuh/v${v}/api/api/spec/spec.yaml"
done
