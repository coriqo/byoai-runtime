"""Entry point of the standalone (PyInstaller) build of `byoai-shield`.

One program does everything the pip install's commands do: started with no
arguments it runs Shield; `enrol`, `install-native-host`, `discover` and the
other subcommands work as documented; and when Chrome starts it with an
extension origin it acts as the native messaging host.
"""
from byoai.integrations.shield_launcher import main

if __name__ == "__main__":
    main()
