# Fragment of mempalace.cli — executed into the package namespace.
# `mempalace personal`: the user's list of names to hide (mempalace/personal/).


def cmd_personal(args):
    from ..personal.entries import PersonalListUnusable

    actions = {
        "init": _personal_init,
        "add": _personal_add,
        "remove": _personal_remove,
        "list": _personal_list,
    }
    action = actions.get(getattr(args, "personal_action", None))
    if action is None:
        print("usage: mempalace personal init [--ssh] [--tailscale]")
        print("       mempalace personal add KIND|ENTRY [FORM ...]")
        print("       mempalace personal remove ENTRY")
        print("       mempalace personal list [--show]")
        sys.exit(2)
    try:
        action(args)
    except PersonalListUnusable as exc:
        _personal_error(f"the {paths.home_as_tilde(exc)}")


def _personal_error(why: str) -> None:
    print(f"mempalace: {why}", file=sys.stderr)
    sys.exit(1)


def _not_for_an_agent() -> None:
    """What an agent reads goes to its provider, so the names are shown to the user alone."""
    from .. import _agents

    left = _agents.variable()
    if left:
        _personal_error(
            "this shows names that are hidden from agents; run it in your own terminal "
            f"({left} is set, as in the shell of an agent)"
        )


def _save_personal(args, before, after) -> None:
    """Write the list if it changed, and tell the palace how long it is. One that is shorter than
    the palace knows is told to the user: its stand-ins can be others than before."""
    from ..personal import entries, palace_record, status

    if after != before:
        try:
            entries.save(after)
        except OSError as exc:
            _personal_error(f"the personal list cannot be written ({type(exc).__name__})")
    palace = os.path.expanduser(args.palace) if args.palace else MempalaceConfig().palace_path
    try:
        palace_record.remember(palace, after)
    except OSError as exc:
        why = type(exc).__name__
        print(f"mempalace: the palace cannot note that there is a list ({why})", file=sys.stderr)
    note = status.note(palace)
    if note:
        print(f"mempalace: {note}", file=sys.stderr)


def _personal_add(args):
    from ..personal import edit, entries

    before = entries.current().entries
    forms = args.forms or _typed_forms()
    if not forms:
        _personal_error("nothing was added: no form was given")
    after, where, said = before, args.entry, []
    for number, form in enumerate(forms, 1):
        try:
            after, name = edit.add(after, where, form)
        except edit.AlreadyThere as exc:
            said.append(str(exc))
            continue
        except edit.NotTaken as exc:
            which = f"form {number}: " if len(forms) > 1 else ""
            _personal_error(f"nothing was added. {which}{exc}")
        where = name.partition(".")[0]
        said += [f"{name} added", *edit.doubts(after, name)]
    _save_personal(args, before, after)
    for line in said:
        print(f"  {line}")


def _typed_forms() -> list:
    """Forms from the terminal or a pipe, one on each line, so that the shell keeps none."""
    forms: list = []
    while True:
        try:
            form = input("  Form, or Enter to end: ").strip()
        except EOFError:
            return forms
        if not form:
            return forms
        forms.append(form)


def _personal_remove(args):
    from ..personal import edit, entries

    before = entries.current().entries
    try:
        after = edit.remove(before, args.entry)
    except edit.NotTaken as exc:
        _personal_error(str(exc))
    _save_personal(args, before, after)
    print(f"  {args.entry.strip().upper()} removed. Its number is not given to another")


def _personal_list(args):
    from ..personal import entries
    from ..personal.listed import stand_in

    if args.show:
        _not_for_an_agent()
    found = entries.current().entries
    _save_personal(args, found, found)
    if not found:
        print("  The personal list is empty. `mempalace personal init` starts one")
        return
    for entry, forms in found.items():
        there = [(stand_in(entry, n), form) for n, form in enumerate(forms, 1) if form]
        if not there:
            print(f"  {entry:<14}  removed")
        elif args.show:
            for name, form in there:
                print(f"  {name:<14}  {form}")
        else:
            print(f"  {entry:<14}  {len(there)} {'form' if len(there) == 1 else 'forms'}")


def _personal_init(args):
    """Ask for each thing that could be in the list. Writes once, after the last answer."""
    from ..personal import entries, palace_record, status, suggest

    _not_for_an_agent()
    before = after = entries.current().entries
    found = list(suggest.suggestions())
    for wanted, look in ((args.ssh, suggest.from_ssh), (args.tailscale, suggest.from_tailscale)):
        if wanted:
            try:
                found += look()
            except suggest.NoAnswer as exc:
                print(f"mempalace: {exc}", file=sys.stderr)
    try:
        for suggestion in found:
            after = _ask_for(after, suggestion)
    except EOFError:
        _personal_error("nothing was written: a question had no answer")
    _save_personal(args, before, after)
    if after == before:
        print("  Nothing was written: there is nothing new for the list")
    else:
        where = paths.home_as_tilde(entries.file())
        print(
            f"\n  The list in {where} has {palace_record.count(len(after))} now; {status.switch()}"
        )
    print("  `mempalace personal add` takes other names: of people, clients, accounts or servers")
    if not (args.ssh and args.tailscale):
        print(
            "  --ssh also looks in ~/.ssh/config, --tailscale asks for the names of your machines"
        )


def _ask_for(after, suggestion):
    """The list with what the user takes of ``suggestion``."""
    from ..personal import edit
    from ..personal.listed import spelled

    where = suggestion.kind
    for number, (form, why) in enumerate(suggestion.forms):
        there = edit.found_as(after, form)
        if there is not None:
            if number == 0 and not there.startswith(where + "_"):
                break
            if number == 0:
                where = there.partition(".")[0]
            continue
        question = f"  {spelled(form)}  ({why}). "
        if suggestion.unsure:
            taken = _yes_or_no(question + "Is it the name of an account? [y/N] ", default=False)
        else:
            taken = _yes_or_no(question + "Hide it? [Y/n] ", default=True)
        if taken:
            try:
                after, name = edit.add(after, where, form)
            except edit.NotTaken as exc:
                print(f"    Left out: {exc}")
                taken = False
            else:
                where = name.partition(".")[0]
        if not taken and number == 0:
            break
    return after


def _yes_or_no(question: str, default: bool) -> bool:
    while True:
        answer = input(question).strip().lower()
        if answer in ("", "y", "yes", "n", "no"):
            return answer[0] == "y" if answer else default
