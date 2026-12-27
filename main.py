"""Entry point. Runs under `python -I`, so only this folder is added to the path."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

USAGE = """usage: webfilter setup [--reset]   create the authenticator secret (sudo)
       webfilter check             check the site lists and settings"""


def main(args):
    if args == ["service"]:
        from webfilter import service
        service.main()
    elif args == ["helper"]:
        from webfilter import firewall
        firewall.main()
    elif args in (["setup"], ["setup", "--reset"]):
        from webfilter import setup_cmd
        setup_cmd.setup("--reset" in args)
    elif args == ["check"]:
        from webfilter import setup_cmd
        setup_cmd.check()
    elif len(args) == 2 and args[0] == "configure" and args[1].isdigit():  # used by install.sh
        from webfilter import setup_cmd
        setup_cmd.configure(int(args[1]))
    elif args in (["proxy-apply"], ["proxy-restore"]):  # used by the scripts
        from webfilter import setup_cmd, sysproxy
        setup_cmd.require_root()
        sysproxy.apply() if args == ["proxy-apply"] else sysproxy.restore()
    else:
        raise SystemExit(USAGE)


main(sys.argv[1:])
