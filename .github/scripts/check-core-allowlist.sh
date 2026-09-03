#!/usr/bin/env bash
# Fork gate: the functional OIDC patch may only touch the allow-listed upstream files, and each
# of the five core composition points has a net line budget (plan section 2).
#
#   .github/scripts/check-core-allowlist.sh [<upstream-base-ref>]   (default: v6.1.0)
set -euo pipefail

BASE="${1:-v6.1.0}"

# path => maximum net added lines (added - removed) allowed against the upstream base.
declare -A BUDGET=(
  [settings.gradle]=1
  [rundeckapp/build.gradle]=1
  [rundeckapp/grails-app/conf/application.groovy]=14
  [rundeckapp/grails-app/conf/application.yml]=1
  [rundeckapp/grails-app/init/rundeckapp/BootStrap.groovy]=20
)

# Everything outside the core budget: the isolated module, tests, docs, distribution and the
# fork custody files. Prefix entries end with '/'.
ALLOWED=(
  grails-rundeck-oidc/
  functional-test/
  docs/
  tasks/
  .github/
  .gitleaks.toml
  FORK.md
  README.md
  SECURITY.md
  lessonLearned.md
  build.gradle
  gradle/verification-metadata.xml
  gradle/resolve-all-dependencies.init.gradle
  # UI dependency registry migration to the internal ProGet feed (no version or integrity change).
  rundeckapp/grails-app/assets/javascripts/_package-manager/.npmrc
  rundeckapp/grails-app/assets/javascripts/_package-manager/package-lock.json
  rundeckapp/grails-spa/packages/ui-trellis/.npmrc
  rundeckapp/grails-spa/packages/ui-trellis/package-lock.json
  rundeckapp/grails-spa/packages/ui-trellis/package.json
)

if ! git rev-parse --verify --quiet "${BASE}^{commit}" >/dev/null; then
  echo "::error::upstream base ${BASE} is not available; fetch tags before running this gate" >&2
  exit 2
fi

allowed() {
  local file="$1" entry
  for entry in "${ALLOWED[@]}"; do
    [[ "${entry}" == \#* ]] && continue
    if [[ "${entry}" == */ ]]; then
      [[ "${file}" == "${entry}"* ]] && return 0
    elif [[ "${file}" == "${entry}" ]]; then
      return 0
    fi
  done
  return 1
}

status=0
while IFS=$'\t' read -r added removed file; do
  [[ -z "${file}" ]] && continue
  if [[ -n "${BUDGET[${file}]+x}" ]]; then
    if [[ "${added}" == "-" ]]; then
      echo "::error file=${file}::binary change in a core composition file" >&2
      status=1
      continue
    fi
    net=$((added - removed))
    if (( net > BUDGET[${file}] )); then
      echo "::error file=${file}::core budget exceeded: net +${net} lines (budget ${BUDGET[${file}]})" >&2
      status=1
    else
      echo "ok  ${file} (+${added} -${removed}, net ${net}/${BUDGET[${file}]})"
    fi
  elif allowed "${file}"; then
    echo "ok  ${file}"
  else
    echo "::error file=${file}::upstream file outside the fork allow-list" >&2
    status=1
  fi
done < <(git diff --numstat "${BASE}...HEAD")

if (( status == 0 )); then
  echo "core allow-list gate passed against ${BASE}"
fi
exit "${status}"
