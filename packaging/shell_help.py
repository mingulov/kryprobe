# SPDX-License-Identifier: GPL-3.0-or-later
"""The manual page and the completions for shells, from the help of the program."""
import re
import subprocess

# `watch` and `run` say in their help that they take the options of `report`.
NOT_FOR = {"watch": {"--compare-rng-reference", "--format"},
           "run": {"--compare-rng-reference", "--format", "--duration", "--interval"}}
FILES = {"man/man1/kryprobe.1": "man", "bash-completion/completions/kryprobe": "bash",
         "zsh/site-functions/_kryprobe": "zsh", "fish/vendor_completions.d/kryprobe.fish": "fish"}


def help_of(program, *command):
    return subprocess.run([program, *command, "--help"], check=True, capture_output=True,
                          text=True).stdout


def commands(text):
    """Names in the list of commands, without those in the list of options."""
    names = re.findall(r"(?m)^  ([a-z][a-z-]+) ", text.split("\noptions:\n")[0])
    return list(dict.fromkeys(names))


def options(text):
    return sorted(set(re.findall(r"(?<![\w-])--[a-z][a-z-]+", text)))


def subcommands(name, text):
    return sorted(set(re.findall(rf"(?m)^(?:usage:|      ) kryprobe {name} ([a-z]+)\b", text)))


def manual(version, pages):
    def plain(text):
        text = text.replace("\\", "\\e").replace("-", "\\-").replace("`", "\\(ga")
        return re.sub(r"(?m)^(?=[.'])", r"\\&", text)

    out = [f'.TH KRYPROBE 1 "" "KryProbe {version}"', ".SH NAME",
           "kryprobe \\- shows which crypto the Linux kernel does, and for whom"]
    for name, text in pages.items():
        title = f"kryprobe {name}".strip().upper()
        out += [f'.SH "{plain(title)}"', ".nf", plain(text.rstrip("\n")), ".fi"]
    out += [".SH SEE ALSO", "/usr/share/doc/kryprobe,", "https://github.com/mingulov/kryprobe", ""]
    return "\n".join(out)


def completions(pages):
    """For each command, its subcommands and its options."""
    found = {name: (subcommands(name, text), options(text)) for name, text in pages.items() if name}
    for name, without in NOT_FOR.items():
        if "report" in found and name in found:
            found[name] = ([], sorted(set(found["report"][1]) - without))
    return found


def bash(found):
    cases = [f"        {name}) subs='{' '.join(subs)}' options='{' '.join(opts)}' ;;"
             for name, (subs, opts) in found.items()]
    return "\n".join([
        "_kryprobe() {",
        "    local word=${COMP_WORDS[COMP_CWORD]} subs='' options='' words=''",
        "    case ${COMP_WORDS[1]} in", *cases, "    esac",
        "    if [ \"$COMP_CWORD\" -eq 1 ]; then",
        f"        words='{' '.join(found)} --help --version'",
        "    elif [[ $word == -* ]]; then",
        "        words=$options",
        "    elif [ \"$COMP_CWORD\" -eq 2 ]; then",
        "        words=$subs",
        "    fi",
        "    mapfile -t COMPREPLY < <(compgen -W \"$words\" -- \"$word\")",
        "}",
        "complete -o default -F _kryprobe kryprobe", ""])


def zsh(found):
    cases = [f"    {name}) subs=({' '.join(subs)}) options=({' '.join(opts)}) ;;"
             for name, (subs, opts) in found.items()]
    return "\n".join([
        "#compdef kryprobe", "local -a subs options", "case $words[2] in", *cases, "esac",
        "if (( CURRENT == 2 )); then",
        f"    compadd -- {' '.join(found)} --help --version",
        "elif [[ $PREFIX == -* ]]; then",
        "    compadd -- $options",
        "elif (( CURRENT == 3 && $#subs )); then",
        "    compadd -- $subs",
        "else",
        "    _files",
        "fi", ""])


def fish(found):
    out = [f"complete -c kryprobe -n __fish_use_subcommand -f -a '{' '.join(found)}'"]
    for name, (subs, opts) in found.items():
        here = f"complete -c kryprobe -n '__fish_seen_subcommand_from {name}'"
        if subs:
            out.append(f"{here} -a '{' '.join(subs)}'")
        out += [f"{here} -l {option[2:]}" for option in opts]
    return "\n".join([*out, ""])


def files(program, version):
    """Content of each of FILES, for below /usr/share."""
    first = help_of(program)
    pages = {"": first, **{name: help_of(program, name) for name in commands(first)}}
    found = completions(pages)
    made = {"man": manual(version, pages), "bash": bash(found), "zsh": zsh(found),
            "fish": fish(found)}
    return {path: made[kind] for path, kind in FILES.items()}
