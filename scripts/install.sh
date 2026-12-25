#!/bin/sh
# This file is also installed as qqup. Nothing runs until the last line is read.
set -eu
CDPATH=''
export CDPATH

usage() {
  cat <<'EOF'
Usage: sh install.sh [--prefix DIR] [--modify-path] [--version X.Y.Z]
       qq update [--check | --version X.Y.Z]

Install the current bundle, a source checkout, or the latest GitHub release.
  --prefix DIR    Install here instead of ~/.qq
  --modify-path   Add or remove our PATH line in your shell profile
  --from-source   Rebuild from a local qq checkout
  --update        Download the latest release even from a checkout
  --version X.Y.Z Download a specific release
  --check         Verify this installation (qq update --check checks for updates)
  --uninstall     Remove the installed SDK, keeping the package cache
  --json          Print one JSON result for scripts
  -q, --quiet     Suppress progress
EOF
}

say() { if [ "$quiet" = no ]; then printf '%s\n' "$*"; fi; }
die() { printf 'qq: %s\n' "$*" >&2; exit 1; }
exists() { [ -e "$1" ] || [ -L "$1" ]; }
valid_version() {
  case "$1" in ''|*[!0-9.]*) return 1 ;; esac
  printf '%s\n' "$1" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
}

# Pass the absolute path even through PATH and symlinks. No global QQ_STD needed.
launcher() {
  if [ -L /proc/self/exe ]; then
    ln -s "../libexec/$1" "$stage/bin/$1"
    return
  fi
  cat > "$stage/bin/$1" <<'EOF'
#!/bin/sh
set -e
case $0 in */*) file=$0 ;; *) file=./$0 ;; esac
while [ -L "$file" ]; do
  dest=$(readlink -- "$file")
  case $dest in /*) file=$dest ;; *) file=${file%/*}/$dest ;; esac
done
exec "${file%/*}/../libexec/${file##*/}" "$@"
EOF
  chmod 755 "$stage/bin/$1"
}

verify() (
  unset QQ_STD
  cd /
  for file in bin/qq bin/qqup libexec/qq std/math.qq $docs; do
    [ -f "$1/$file" ] || die "missing $1/$file"
  done
  version=$("$1/bin/qq" --version) || die 'cannot run installed compiler'
  valid_version "${version#qq }" || die "unexpected version: $version"
  if [ -n "$requested" ]; then
    [ "$version" = "qq $requested" ] || die "expected qq $requested, found $version"
  fi
  probe=$(PATH="$1/bin${PATH+:$PATH}" command qq find 'parse decimal' --json)
  case "$probe" in *parse_f64*) ;; *) die "cannot find the installed standard library" ;; esac
  "$1/bin/qq" check --no-cache "$1/std/fs.qq" >&2 || die 'cannot check the installed standard library'
  printf '%s\n' "$version"
)

verify_tar() {
  arc=$1 top=$2
  LC_ALL=C tar -tvzf "$arc" | awk '
    {
      m = $1
      c = substr(m, 1, 1)
      if (c != "-" && c != "d") exit 1
      if (index(m, "s") > 0 || index(m, "S") > 0) exit 1
      n++
    }
    END { if (n < 1) exit 1 }
  ' || die 'archive contains unsafe entry type or permissions'
  LC_ALL=C tar -tzf "$arc" | awk -v pfx="$top/" -v top="$top" '
    {
      if ($0 == "" || substr($0, 1, 1) == "/") exit 1
      if ($0 != top && $0 != pfx && substr($0, 1, length(pfx)) != pfx) exit 1
      if ($0 ~ /(^|\/)\.\.(\/|$)/) exit 1
      n++
    }
    END { if (n < 1) exit 1 }
  ' || die 'archive contains unexpected path'
}

fetch() {
  curl -q -fLsS --proto '=https' --proto-redir '=https' --retry 2 -o "$2" "$1"
}

release() {
  case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) target=aarch64-macos ;;
    Linux-aarch64|Linux-arm64) target=aarch64-linux ;;
    Linux-x86_64) target=x86_64-linux ;;
    *) die 'no binary release for this host. See https://qq-lang.com/contributing/' ;;
  esac
  url=https://github.com/qq-core/qq/releases
  asset=latest/download
  if [ -n "$requested" ]; then asset=download/v$requested; fi
  fetch "$url/$asset/SHA256SUMS.txt" "$lock/sums" || die "cannot download $asset/SHA256SUMS.txt"
  # Pin the archive to the tag in the manifest, even if latest changes mid-install.
  row=$(awk -v t="$target" 'NF==2 && $2 ~ ("^qq-v[0-9]+[.][0-9]+[.][0-9]+-" t "[.]tar[.]gz$") {
    print $1, $2; n++
  } END {if (n!=1) exit 1}' "$lock/sums") || die "expected one $target archive"
  sha=${row%% *}
  printf '%s\n' "$sha" | grep -Eq '^[0-9a-f]{64}$' || die 'invalid release checksum'
  name=${row#* }
  tag=${name#qq-v}; tag=${tag%-"$target".tar.gz}
  [ -z "$requested" ] || [ "$requested" = "$tag" ] || die 'release tag mismatch'
  requested=$tag
  if [ "$mode" = check ]; then
    version=$(verify_current)
    available=$tag
    say "Installed: $version"
    say "Available: qq $tag"
    return
  fi
  if [ -n "$old" ] && [ "$(cat "$old/.qq-installed")" = "$sha" ]; then
    version=$(verify "$old")
    return
  fi
  say "Downloading qq $tag ($target)"
  fetch "$url/download/v$tag/$name" "$lock/$name"
  if command -v sha256sum >/dev/null; then
    actual=$(sha256sum < "$lock/$name")
  else
    actual=$(shasum -a 256 < "$lock/$name")
  fi
  [ "${actual%% *}" = "$sha" ] || die 'archive checksum mismatch'
  top=${name%.tar.gz}
  verify_tar "$lock/$name" "$top"
  mkdir -m 700 "$lock/extract"
  tar -xzf "$lock/$name" -C "$lock/extract" --no-same-owner --no-same-permissions
  root=$lock/extract/$top
  [ -d "$root" ] && [ ! -L "$root" ] || die 'invalid archive root'
}

source_build() {
  [ -f "$root/selfhost/bootstrap.sh" ] || die 'use --from-source in a qq checkout'
  if [ -z "${QQC0:-}" ]; then
    (cd "$root" && cargo build --release --bin qqc --target-dir target)
  fi
  bash "$root/selfhost/bootstrap.sh" --install
}

# Only the active, marked SDK is ours. The prefix may already contain ~/.qq/pkg.
current() {
  old=''
  if exists "$prefix/current"; then
    link=$(readlink "$prefix/current") || die "refusing to replace $prefix/current"
    case "$link" in .sdk-????????) ;; *) die 'invalid SDK link' ;; esac
    case "$link" in */*) die 'invalid SDK link' ;; esac
    old=$prefix/$link
    [ ! -L "$old" ] && [ -f "$old/.qq-installed" ] && [ ! -L "$old/.qq-installed" ] ||
      die 'missing installation marker'
  fi
  for item in $links; do
    path=$prefix/$item
    if exists "$path"; then
      [ -n "$old" ] && [ "$(readlink "$path")" = "current/$item" ] ||
        die "refusing to overwrite $path"
    fi
  done
}

verify_current() {
  [ -n "$old" ] || die "qq is not installed at $prefix"
  requested='' verify "$prefix"
}

activate() {
  if [ "$download" = yes ]; then
    release
    [ -n "$root" ] || return 0
  elif [ "$source" = yes ] || [ ! -x "$root/bin/qq" ]; then
    if [ "$json" = yes ]; then source_build >&2; else source_build; fi
  fi
  stage=$(mktemp -d "$prefix/.sdk-XXXXXXXX")
  [ -x "$root/bin/qq" ] || die "missing $root/bin/qq"
  mkdir "$stage/bin"
  if [ "$download" = yes ]; then
    mv "$root/bin" "$stage/libexec"
    mv "$root/std" "$root/skills" "$root/ai.txt" "$root/llms.txt" "$root/SPEC.md" "$root/STABILITY.md" "$root/LICENSE" "$stage"
  else
    mkdir -p "$stage/libexec" "$stage/skills/qq" "$stage/std"
    for file in $docs; do cp "$root/$file" "$stage/$file"; done
    cp "$root/bin/qq" "$stage/libexec/"
    if [ -x "$root/bin/qq-a64" ]; then cp "$root/bin/qq-a64" "$stage/libexec/"; fi
    (cd "$root/std" && find . -type f -name '*.qq' -print > "$lock/modules" &&
      tar -cf "$lock/stdlib.tar" -T "$lock/modules")
    tar -xf "$lock/stdlib.tar" -C "$stage/std"
  fi
  launcher qq
  if [ -x "$stage/libexec/qq-a64" ]; then launcher qq-a64; fi
  cp "$root/scripts/install.sh" "$stage/bin/qqup"
  chmod 755 "$stage/bin/qqup"
  printf '%s\n' "$sha" > "$stage/.qq-installed"
  version=$(verify "$stage")
  # BSD mv -h and GNU mv -T both replace a directory symlink without following it.
  ! exists "$lock/current" || die 'unexpected staging entry'
  ln -s "${stage##*/}" "$lock/current"
  case "$(uname -s)" in
    Darwin) mv -fh "$lock/current" "$prefix/current" ;;
    *) mv -fT "$lock/current" "$prefix/current" ;;
  esac
  stage='' changed=true
  if [ -n "$old" ]; then rm -rf "$old"; fi
}

install() {
  activate
  # Publish aliases only after the switch. A retry can also restore missing links.
  for item in $links; do
    if ! exists "$prefix/$item"; then
      ln -s "current/$item" "$prefix/$item"
      changed=true
    fi
  done
  if [ "$changed" = true ]; then say "Installed $version in $prefix"
  else say "$version is already installed"; fi
}

uninstall() {
  if [ -z "$old" ] && [ -d "$prefix/pkg" ]; then return; fi
  [ -n "$old" ] || die "no managed qq installation at $prefix"
  for item in $links current; do rm -f "$prefix/$item"; done
  rm -rf "$old"
  changed=true
  say "Removed qq from $prefix"
}

profile() {
  escaped=$(printf '%s' "$prefix/bin" | sed 's/[\\"$`]/\\&/g')
  export_path="export PATH=\"$escaped:\$PATH\""
  if [ "$modify" = no ]; then
    case ":${PATH-}:" in
      *":$prefix/bin:"*) ;;
      *) if [ "$mode" = install ]; then say "For this shell, run: $export_path"; fi ;;
    esac
    return
  fi
  shell=${SHELL:-sh}
  line="case \":\$PATH:\" in *\":$escaped:\"*) ;; *) $export_path ;; esac # qq installer"
  case ${shell##*/} in
    zsh) rc=${ZDOTDIR:-$HOME}/.zshrc ;;
    bash)
      rc=$HOME/.bashrc
      if [ ! -f "$rc" ] && [ -f "$HOME/.bash_profile" ]; then rc=$HOME/.bash_profile; fi ;;
    sh|dash|ksh) rc=$HOME/.profile ;;
    fish)
      rc=${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/qq.fish
      fish_esc=$(printf '%s' "$prefix/bin" | sed 's/[\\"$]/\\&/g')
      line="contains -- \"$fish_esc\" \$PATH; or set -gx PATH \"$fish_esc\" \$PATH # qq installer" ;;
    *) say "Add $prefix/bin to your shell's PATH manually"; return ;;
  esac
  if [ -f "$rc" ] && grep -Fqx -- "$line" "$rc"; then
    if [ "$mode" = uninstall ]; then
      QQ_LINE=$line awk '$0!=ENVIRON["QQ_LINE"]' < "$rc" > "$lock/profile"
      cat "$lock/profile" > "$rc"
      changed=true
    fi
  elif [ "$mode" = install ]; then
    mkdir -p -- "$(dirname -- "$rc")"
    if [ -s "$rc" ] && [ -n "$(tail -c 1 "$rc")" ]; then printf '\n' >> "$rc"; fi
    printf '%s\n' "$line" >> "$rc"
    changed=true
    say "Added $prefix/bin to $rc. Open a new terminal to use qq."
  fi
}

cleanup() {
  if [ -n "$stage" ] && [ "$(readlink "$prefix/current" || :)" != "${stage##*/}" ]; then
    rm -rf "$stage"
  fi
  rm -rf "$lock"
  if [ "$mode" = uninstall ] && [ "$changed" = true ]; then rmdir "$prefix" 2>/dev/null || :; fi
}

main() {
  mode=install quiet=no modify=no source=no download=no updater=no
  json=no changed=false version='' available=''
  docs='ai.txt llms.txt STABILITY.md SPEC.md LICENSE skills/qq/SKILL.md'
  links='bin libexec std skills ai.txt llms.txt STABILITY.md SPEC.md LICENSE'
  stage='' root='' requested='' sha=local
  prefix=${HOME:-}/.qq
  case "$0" in
    */qqup)
      prefix=$(cd -P -- "$(dirname -- "$0")/../.." && pwd)
      updater=yes download=yes ;;
    qqup)
      self=$(command -v -- "$0" || :)
      case "$self" in */qqup) prefix=$(cd -P -- "$(dirname -- "$self")/../.." && pwd); updater=yes download=yes ;;
        *) die 'run qqup from its installed path' ;; esac ;;
    */install.sh|install.sh)
      dir=$(cd -P -- "$(dirname -- "$0")" && pwd)
      if [ "${dir##*/}" = scripts ]; then root=${dir%/*}; fi ;;
  esac
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --prefix) [ "$#" -gt 1 ] || die 'missing directory'; prefix=$2; shift ;;
      --prefix=*) prefix=${1#*=} ;;
      --from-source) source=yes ;;
      --modify-path) modify=yes ;;
      --update) download=yes ;;
      --check|--uninstall) [ "$mode" = install ] || die 'conflicting options'; mode=${1#--} ;;
      --version)
        [ "$#" -gt 1 ] || die 'missing version'
        valid_version "$2" || die 'expected --version X.Y.Z'
        requested=$2; download=yes; shift ;;
      --json) json=yes quiet=yes ;;
      -q|--quiet) quiet=yes ;;
      -h|--help) usage; return ;;
      *) die "unknown option: $1 (try --help)" ;;
    esac
    shift
  done
  if [ "$mode" != install ] && { [ -n "$requested" ] || [ "$source" = yes ]; }; then
    die 'use --version or --from-source only for installs'
  fi
  [ -n "$root" ] || download=yes
  if [ "$download" = yes ] && [ "$source" = yes ]; then die 'expected a checkout for --from-source'; fi
  if [ "$download" = yes ]; then root=''; fi
  case "$prefix" in
    \~/*)
      case "${HOME:-}" in /*) prefix=$HOME/${prefix#\~/} ;; *) die 'invalid HOME directory' ;; esac ;;
    ''|\~) die 'invalid installation directory' ;;
    /*) ;;
    *) prefix=$PWD/$prefix ;;
  esac
  while [ "$prefix" != / ] && [ "${prefix%/}" != "$prefix" ]; do prefix=${prefix%/}; done
  case "$prefix" in
    ''|/|/.qq|*/.|*/..|*:*|*'
'*) die 'invalid installation directory' ;;
  esac
  if [ "$mode" = uninstall ] && ! exists "$prefix"; then return 0; fi
  if [ -f "$prefix/.qq-installed" ]; then
    die "legacy qq installation at $prefix. Remove it with the original installer or choose another --prefix."
  fi
  if [ "$modify" = yes ] && [ -z "${HOME:-}" ]; then die '--modify-path requires HOME'; fi
  [ ! -L "$prefix" ] || die 'prefix must not be a symlink'
  if [ "$mode" = install ]; then mkdir -p -- "$prefix"; fi
  [ -d "$prefix" ] || die "no installation at $prefix"
  prefix=$(cd -- "$prefix" && pwd)
  phys=$(cd -P -- "$prefix" && pwd)
  case "$prefix" in
    ''|/|/.qq|*:*|*'
'*) die 'invalid installation directory' ;;
  esac
  case "$phys" in
    ''|/|/.qq|*:*|*'
'*) die 'invalid installation directory' ;;
  esac
  [ ! "$prefix" -ef / ] || die 'refusing to install at /'
  if [ -n "${HOME:-}" ] && [ "$prefix" -ef "$HOME" ]; then die 'use a dedicated directory like ~/.qq'; fi
  if [ "$mode" = check ] && [ "$updater" = no ]; then
    current
    version=$(verify_current)
    say "OK: $version at $prefix"
    return
  fi
  mkdir -m 700 "$prefix/.qq-install" || die "another install is using $prefix"
  lock=$prefix/.qq-install
  trap 'exit 1' HUP INT TERM
  current
  case "$mode" in
    uninstall) uninstall ;;
    check) release; return ;;
    install) install ;;
  esac
  profile
}

result() {
  status=$?
  if [ -n "$lock" ]; then cleanup; fi
  if [ "$json" = yes ]; then
    if [ "$status" -ne 0 ]; then
      printf '%s\n' '{"ok":false,"err":"install_failed"}'
    else
      printf '{"ok":true,"changed":%s' "$changed"
      if [ -n "$version" ]; then printf ',"version":"%s"' "${version#qq }"; fi
      if [ -n "$available" ]; then printf ',"available":"%s"' "$available"; fi
      printf '}\n'
    fi
  fi
  exit "$status"
}

lock=''
trap result EXIT
main "$@"
