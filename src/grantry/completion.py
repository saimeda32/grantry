"""Shell completion scripts for grantry.

`grantry completion <shell>` prints one of these; you source it from your shell
rc file. Completion for an identity argument calls the hidden
`grantry _complete-identities`, which reads the local identity cache, so pressing
TAB never blocks on the network.
"""

from __future__ import annotations

SHELLS = ("bash", "zsh", "fish")

# Kept in sync with the subcommands registered in cli.py.
_SUBS = (
    "demo login logout version instances use ls audit mcp graph run switch "
    "credential-process console populate check status doctor init admin install "
    "uninstall completion"
)

_BASH = """\
_grantry_complete() {{
    local cur prev sub
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    sub="${{COMP_WORDS[1]}}"
    if [ "$COMP_CWORD" -eq 1 ]; then
        COMPREPLY=( $(compgen -W "{subs}" -- "$cur") )
        return
    fi
    # An identity flag anywhere (e.g. admin assignments --as, credential-process
    # --identity, run --profile) completes to your identities.
    case "$prev" in
        --as|--identity|--profile)
            COMPREPLY=( $(compgen -W "$(grantry _complete-identities 2>/dev/null)" -- "$cur") )
            return
            ;;
    esac
    case "$sub" in
        run|switch|console)
            if [ "$COMP_CWORD" -eq 2 ]; then
                COMPREPLY=( $(compgen -W "$(grantry _complete-identities 2>/dev/null)" -- "$cur") )
            fi
            ;;
        completion)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") )
            ;;
    esac
}}
complete -F _grantry_complete grantry
# Lets 'grantry doctor' tell "configured but not reloaded" from "active".
export GRANTRY_COMPLETION_LOADED={version}
"""

_ZSH = """\
_grantry_complete() {{
    local -a subs
    subs=({subs})
    if (( CURRENT == 2 )); then
        compadd -- $subs
        return
    fi
    # An identity flag anywhere completes to your identities.
    case "${{words[CURRENT-1]}}" in
        --as|--identity|--profile)
            compadd -- ${{(f)"$(grantry _complete-identities 2>/dev/null)"}}
            return
            ;;
    esac
    case "${{words[2]}}" in
        run|switch|console)
            (( CURRENT == 3 )) && compadd -- ${{(f)"$(grantry _complete-identities 2>/dev/null)"}}
            ;;
        completion)
            compadd bash zsh fish
            ;;
    esac
}}
compdef _grantry_complete grantry
# Lets 'grantry doctor' tell "configured but not reloaded" from "active".
export GRANTRY_COMPLETION_LOADED={version}
"""

_FISH = (
    "function __grantry_ids\n"
    "    grantry _complete-identities 2>/dev/null\n"
    "end\n"
    "complete -c grantry -f\n"
    'complete -c grantry -n __fish_use_subcommand -a "{subs}"\n'
    'complete -c grantry -n "__fish_seen_subcommand_from run switch console" -a "(__grantry_ids)"\n'
    # An identity flag anywhere completes to your identities.
    'complete -c grantry -l as -a "(__grantry_ids)"\n'
    'complete -c grantry -l identity -a "(__grantry_ids)"\n'
    'complete -c grantry -l profile -a "(__grantry_ids)"\n'
    'complete -c grantry -n "__fish_seen_subcommand_from completion" -a "bash zsh fish"\n'
    # Lets 'grantry doctor' tell "configured but not reloaded" from "active".
    "set -gx GRANTRY_COMPLETION_LOADED {version}\n"
)

_TEMPLATES = {"bash": _BASH, "zsh": _ZSH, "fish": _FISH}


def completion_script(shell: str) -> str:
    from grantry import __version__

    template = _TEMPLATES[shell]
    return template.format(subs=_SUBS, version=__version__)
