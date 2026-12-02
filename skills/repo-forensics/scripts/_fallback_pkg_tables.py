#!/usr/bin/env python3
"""Package-manager option tables for hook_adapter missing-helper fallback.

Kept separate from hook_adapter.py so the adapter stays compact. Pure stdlib,
Python 3.8 compatible, zero I/O on import.
"""


def _fs(words):
    return frozenset(words.split())


# Per-package-manager table for missing-helper mode:
#   tool -> (val_flags, bool_flags, optval_flags, deny_sub1_or_None, deny_sub2_pairs)
# val_flags always consume the next word; bool_flags never consume it;
# optval_flags map flag -> frozenset of legal values and consume the next word
# only when it matches one of those values. Unknown options fail closed.
FALLBACK_PKG_TABLE = {
    "npx": (frozenset(), frozenset(), {}, None, ()),
    "bunx": (frozenset(), frozenset(), {}, None, ()),
    "uvx": (frozenset(), frozenset(), {}, None, ()),
    "npm": (
        _fs(
            "--_auth --access --also --audit-level --auth-type --before --browser --ca --cache "
            "--cache-max --cache-min --cafile --call --cert --cidr --cpu --depth --diff "
            "--diff-dst-prefix --diff-src-prefix --diff-unified --editor --enjoy-by "
            "--expect-result-count --fetch-retries --fetch-retry-factor --fetch-retry-maxtimeout "
            "--fetch-retry-mintimeout --fetch-timeout --git --globalconfig --heading --https-proxy "
            "--include --init-author-email --init-author-name --init-author-url --init-license "
            "--init-module --init-type --init-version --init.author.email --init.author.name "
            "--init.author.url --init.license --init.module --init.version --install-strategy "
            "--key --libc --local-address --location --lockfile-version --loglevel --logs-dir "
            "--logs-max --maxsockets --message --node-gyp --node-options --noproxy --omit --only "
            "--os --otp --pack-destination --package --prefix --preid --provenance-file --proxy "
            "--reg --registry --replace-registry-host --save-prefix --sbom-format --sbom-type "
            "--scope --script-shell --searchexclude --searchlimit --searchopts --searchstaleness "
            "--shell --tag --tag-version-prefix --umask --user-agent --userconfig --viewer "
            "--which --workspace -C -L -c -m -w"
        ),
        _fs(
            "-h -H -? -v -s -q -d -dd -ddd -a -f -g -l -p -S -B -D -E -O -P -y -n "
            "--all --allow-same-version --audit --bin-links --commit-hooks --desc --description "
            "--dev --diff-ignore-all-space --diff-name-only --diff-no-prefix --diff-text --dry-run "
            "--engine-strict --expect-results --force --foreground-scripts --format-package-lock "
            "--fund --git-tag-version --global --global-style --help --if-present --ignore-scripts "
            "--include-staged --include-workspace-root --init-private --install-links --iwr --json "
            "--legacy-bundling --legacy-peer-deps --link --local --long --no --no-color --offline "
            "--omit-lockfile-registry-resolved --optional --package-lock --package-lock-only "
            "--parseable --peer --porcelain --prefer-dedupe --prefer-offline --prefer-online "
            "--production --progress --provenance --quiet --read-only --readonly --rebuild-bundle "
            "--save --save-bundle --save-dev --save-exact --save-optional --save-peer --save-prod "
            "--shrinkwrap --sign-git-commit --sign-git-tag --silent --strict-peer-deps --strict-ssl "
            "--timing --unicode --update-notifier --usage --verbose --version --versions "
            "--workspaces --workspaces-update --ws --yes"
        ),
        {"--color": frozenset(("true", "false", "always"))},
        _fs("install i add update exec x create init"),
        (),
    ),
    "pnpm": (
        _fs(
            "-C --dir -F --filter --filter-prod --test-pattern --changed-files-ignore-pattern "
            "--config --store-dir --virtual-store-dir --modules-dir --cache-dir --state-dir "
            "--registry --loglevel --reporter --color --workspace-concurrency --network-concurrency "
            "--fetch-retries --fetch-retry-factor --fetch-retry-mintimeout --fetch-retry-maxtimeout "
            "--fetch-timeout --npm-path --use-node-version --node-linker "
            "--shamefully-hoist-pattern --public-hoist-pattern --hoist-pattern --prefix "
            "--userconfig --globalconfig"
        ),
        _fs(
            "-h --help -v --version -r --recursive -w --workspace-root -s --silent "
            "--aggregate-output --stream --offline --prefer-offline --frozen-lockfile "
            "--ignore-scripts --no-color --use-stderr --workspace-packages --fail-if-no-match"
        ),
        {},
        _fs("install i add update dlx create"),
        (),
    ),
    "bun": (
        _fs("--cwd -c --config --env-file"),
        _fs("-h --help -v --version --revision --silent --no-env-file"),
        {},
        _fs("install i add update x"),
        (),
    ),
    "yarn": (
        _fs(
            "--cwd --cache-folder --global-folder --modules-folder --preferred-cache-folder "
            "--registry --network-timeout --network-concurrency --mutex --proxy --https-proxy "
            "--cafile --otp --emoji --link-folder --scripts-prepend-node-path --use-yarnrc "
            "--enable-pnp-mode --mode"
        ),
        _fs(
            "-h --help -v --version -s --silent --verbose --json --offline --prefer-offline "
            "--frozen-lockfile --ignore-engines --ignore-optional --ignore-platform --ignore-scripts "
            "--no-bin-links --no-default-rc --no-emoji --no-lockfile --no-node-version-check "
            "--no-progress --non-interactive --production --prod --pure-lockfile --strict-semver "
            "--check-files --flat --force --har --immutable --no-color"
        ),
        {},
        _fs("install add dlx create"),
        (),
    ),
    "pip": (
        _fs(
            "--python --log --log-file --proxy --retries --timeout --default-timeout "
            "--exists-action --trusted-host --cert --client-cert --cache-dir --keyring-provider "
            "--use-feature --use-deprecated --resume-retries"
        ),
        _fs(
            "-h --help --debug --isolated --require-virtualenv -v -vv -vvv --verbose -V --version "
            "-q -qq -qqq --quiet --no-input --no-proxy-env --no-cache-dir "
            "--disable-pip-version-check --no-color --no-python-version-warning"
        ),
        {},
        _fs("install"),
        (),
    ),
    "pipx": (
        frozenset(),
        _fs("-h --help --version -q --quiet -v --verbose --global"),
        {},
        _fs("install run"),
        (),
    ),
    "uv": (
        _fs("--directory --project --config-file --cache-dir -p --python --color"),
        _fs("-h --help -V --version -q --quiet -v --verbose -n --no-cache --offline --no-config --no-progress"),
        {},
        _fs("add run"),
        frozenset((("pip", "install"), ("tool", "install"), ("tool", "run"))),
    ),
    "gem": (
        _fs("--config-file -s --source"),
        _fs("-h --help -v --version -q --quiet -V --verbose --debug"),
        {},
        _fs("install update"),
        (),
    ),
    "cargo": (
        _fs("-C --config --color -Z"),
        _fs("-h --help -V --version -q --quiet -v -vv --verbose --offline --frozen --locked --list"),
        {},
        _fs("install"),
        (),
    ),
    "go": (_fs("-C"), _fs("-h --help"), {}, _fs("get install"), ()),
    "brew": (frozenset(), _fs("-h --help -v --version -q --quiet -d --debug"), {}, _fs("install upgrade"), ()),
    "clawhub": (_fs("--registry --dir"), _fs("-h --help -v --version -q --quiet"), {}, _fs("install publish"), ()),
    "openclaw": (
        _fs("--config --profile"),
        _fs("-h --help -v --version -q --quiet"),
        {},
        frozenset(),
        frozenset((("skills", "install"), ("skills", "update"), ("plugins", "install"), ("plugins", "update"))),
    ),
    "composer": (
        _fs("-d --working-dir"),
        _fs(
            "-h --help -q --quiet -V --version --ansi --no-ansi -n --no-interaction --profile "
            "--no-plugins --no-scripts --no-cache -v -vv -vvv --verbose"
        ),
        {},
        frozenset(),
        (),
    ),
}
