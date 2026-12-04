#!/usr/bin/env bash
set -euo pipefail

script_dir="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
out_dir="${IP_INTEL_DIR:-$script_dir/../data/ip-intel}"
refresh="${IP_INTEL_REFRESH:-1}"

mkdir -p "$out_dir"

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  else
    shasum -a 256 "$file" | awk '{print $1}'
  fi
}

is_valid_mmdb() {
  local file="$1"
  [ -s "$file" ]
}

fetch_file() {
  local url="$1"
  local output="$2"
  local accept="$3"
  local attempt
  local -a curl_args

  curl_args=(
    -fL --silent --show-error
    --connect-timeout 20 --max-time 180
    --retry 2 --retry-delay 2
    -H "Accept: $accept"
    -H 'User-Agent: swcc-residential-ci'
    -H 'X-GitHub-Api-Version: 2022-11-28'
  )

  # Only attach GITHUB_TOKEN to api.github.com requests; curl drops Authorization
  # on cross-host redirects (e.g. objects.githubusercontent.com) by default.
  if [ -n "${GITHUB_TOKEN:-}" ] && [[ "$url" == https://api.github.com/* ]]; then
    curl_args+=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
  fi

  for attempt in 1 2 3; do
    if curl "${curl_args[@]}" -o "${output}.tmp" "$url"; then
      mv "${output}.tmp" "$output"
      return 0
    fi
    rm -f "${output}.tmp"
    if [ "$attempt" -lt 3 ]; then
      sleep $((attempt * 2))
    fi
  done
  return 1
}

verify_and_install() {
  local tmp_file="$1"
  local output="$2"
  local expected_sha256="$3"
  local actual_sha256

  actual_sha256="$(sha256_file "$tmp_file")"
  if [ "$actual_sha256" != "$expected_sha256" ]; then
    echo "::warning::SHA-256 mismatch for ${output} (expected ${expected_sha256}, got ${actual_sha256})." >&2
    rm -f "$tmp_file"
    return 1
  fi
  mv "$tmp_file" "$output"
  return 0
}

fetch_pinned_asset() {
  local url="$1"
  local output="$2"
  local expected_sha256="$3"
  local tmp_file="${output}.download.$$"

  if [ -s "$output" ] && [ "$(sha256_file "$output")" = "$expected_sha256" ]; then
    echo "cached ${output}: OK"
    return 0
  fi

  if fetch_file "$url" "$tmp_file" 'application/octet-stream' &&
    verify_and_install "$tmp_file" "$output" "$expected_sha256"; then
    echo "${output}: OK"
    return 0
  fi

  rm -f "$tmp_file"
  return 1
}

fetch_latest_release_asset() {
  local repo="$1"
  local asset_name="$2"
  local output="$3"
  local fallback_url="${4:-}"
  local fallback_sha256="${5:-}"
  local fallback_sha256_url="${6:-}"

  if [ "$refresh" = "0" ] && is_valid_mmdb "$output"; then
    echo "cached ${output}: OK (daily cache hit)"
    return 0
  fi

  local metadata
  local latest_url
  local asset_json
  local tag_name
  local asset_id
  local browser_url
  local digest
  local expected_sha256
  local asset_url
  local tmp_file="${output}.download.$$"

  metadata="$(mktemp)"
  latest_url="https://api.github.com/repos/${repo}/releases/latest"

  if fetch_file "$latest_url" "$metadata" 'application/vnd.github+json'; then
    asset_json="$(jq -c --arg name "$asset_name" \
      '[.assets[] | select(.name == $name)][0] // empty' \
      "$metadata" 2>/dev/null || true)"
    tag_name="$(jq -r '.tag_name // empty' "$metadata" 2>/dev/null || true)"
    asset_id="$(printf '%s' "$asset_json" | jq -r '.id // empty' 2>/dev/null || true)"
    browser_url="$(printf '%s' "$asset_json" | jq -r '.browser_download_url // empty' 2>/dev/null || true)"
    digest="$(printf '%s' "$asset_json" | jq -r '.digest // empty' 2>/dev/null || true)"
    expected_sha256="${digest#sha256:}"

    if [ -n "$asset_json" ] &&
      [ -n "$tag_name" ] &&
      [ -n "$asset_id" ] &&
      [[ "$expected_sha256" =~ ^[0-9a-fA-F]{64}$ ]]; then
      expected_sha256="$(printf '%s' "$expected_sha256" | tr '[:upper:]' '[:lower:]')"
      if [ -s "$output" ] && [ "$(sha256_file "$output")" = "$expected_sha256" ]; then
        echo "cached ${output}: OK (matches latest ${repo}@${tag_name})"
        rm -f "$metadata"
        return 0
      fi

      asset_url="https://api.github.com/repos/${repo}/releases/assets/${asset_id}"
      echo "Fetching ${repo}/${asset_name} (${tag_name}, asset ${asset_id})"
      if fetch_file "$asset_url" "$tmp_file" 'application/octet-stream' &&
        verify_and_install "$tmp_file" "$output" "$expected_sha256"; then
        echo "${output}: OK (${repo}@${tag_name})"
        rm -f "$metadata"
        return 0
      fi
      rm -f "$tmp_file"

      if [ -n "$browser_url" ] &&
        fetch_file "$browser_url" "$tmp_file" 'application/octet-stream' &&
        verify_and_install "$tmp_file" "$output" "$expected_sha256"; then
        echo "${output}: OK (${repo}@${tag_name} via browser URL)"
        rm -f "$metadata"
        return 0
      fi
      rm -f "$tmp_file"
    fi
  fi
  rm -f "$metadata"

  # Fallback 1: keep previously cached, verified file (stale-while-revalidate).
  if is_valid_mmdb "$output"; then
    echo "::warning::Latest ${repo}/${asset_name} refresh failed; keeping cached ${output}."
    return 0
  fi

  # Fallback 2: direct download verified against release .sha256 sidecar (no GitHub API needed).
  if [ -n "$fallback_url" ] && [ -n "$fallback_sha256_url" ]; then
    local sha_file
    local sidecar_sha256
    sha_file="$(mktemp)"
    if fetch_file "$fallback_sha256_url" "$sha_file" 'application/octet-stream'; then
      sidecar_sha256="$(awk '{print $1; exit}' "$sha_file" | tr '[:upper:]' '[:lower:]')"
      if [[ "$sidecar_sha256" =~ ^[0-9a-f]{64}$ ]] &&
        fetch_file "$fallback_url" "$tmp_file" 'application/octet-stream' &&
        verify_and_install "$tmp_file" "$output" "$sidecar_sha256"; then
        echo "${output}: OK (verified via direct sidecar sha256)"
        rm -f "$sha_file"
        return 0
      fi
    fi
    rm -f "$sha_file" "$tmp_file"
  fi

  # Fallback 3: pinned direct release URL + SHA-256.
  if [ -n "$fallback_url" ] && [ -n "$fallback_sha256" ]; then
    echo "::warning::Latest ${repo}/${asset_name} unavailable; trying pinned fallback."
    if fetch_pinned_asset "$fallback_url" "$output" "$fallback_sha256"; then
      return 0
    fi
  fi

  echo "::error::Failed to fetch ${repo}/${asset_name} and no cached copy is available." >&2
  return 1
}

fetch_pinned_asset \
  'https://github.com/openasn/openasn/releases/download/v2026.10.18/openasn.mmdb' \
  "${out_dir}/openasn.mmdb" \
  'a815a171097dbd8053c2776a03bd6fafe9416426baf5c23d408ef099b63f1885'

fetch_latest_release_asset \
  'davidscarth/open-anonymous-ip' \
  'open-anonymous-ip-plus.mmdb' \
  "${out_dir}/open-anonymous-ip-plus.mmdb" \
  'https://github.com/davidscarth/open-anonymous-ip/releases/download/latest/open-anonymous-ip-plus.mmdb' \
  '' \
  'https://github.com/davidscarth/open-anonymous-ip/releases/download/latest/open-anonymous-ip-plus.mmdb.sha256'

fetch_latest_release_asset \
  'NetworkCats/Merged-IP-Data' \
  'Merged-IP.mmdb' \
  "${out_dir}/Merged-IP.mmdb" \
  'https://github.com/NetworkCats/Merged-IP-Data/releases/download/2026.12.04/Merged-IP.mmdb' \
  'dca3687a258bdd213cec80d6054ee3ba8e9b488aed317f4c3ca41e9bf643ddf5'
