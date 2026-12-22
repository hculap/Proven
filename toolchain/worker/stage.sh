#!/bin/bash
# Loaded from the host only, before entering the private guest.
worker_observer_files() {
    local here=$1 root=$2 controls=$3
    install -m444 "$here/../worker/observe.py" "$root/operator/tools/"
    install -m444 "$here/../worker/records.py" "$root/operator/tools/"
    if [[ $(<"$controls/experiment.txt") =~ ^phase-(0[789]|(1[0-9]|2[0-5]|27))$ ]]; then
        install -m444 "$here/../worker/workerpipes.py" "$root/operator/tools/"
    fi
    if [[ $(<"$controls/experiment.txt") == phase-15 ]]; then
        install -m444 "$here/../worker/layout/decoder.py" "$root/operator/tools/"
    fi
    if [[ $(<"$controls/experiment.txt") == phase-12 ]]; then
        install -m444 "$here/../worker/prefix/decoder.py" "$root/operator/tools/"
    fi
    if [[ $(<"$controls/experiment.txt") =~ ^phase-(1[179]|2[0-4])$ ]]; then
        install -m444 "$here/../worker/wire/decoder.py" "$root/operator/tools/"
    fi
    if [[ $(<"$controls/experiment.txt") == phase-09 ]]; then
        install -m444 "$here/../worker/lower-ram/decoder.py" "$root/operator/tools/"
    fi
    if [[ $(<"$controls/experiment.txt") == phase-08 ]]; then
        install -m444 "$here/../worker/decoded/decoder.py" "$root/operator/tools/"
    fi
    if [[ -f $root/operator/tools/decoder.py || $(<"$controls/experiment.txt") == phase-05 ]]; then
        install -m444 "$here/../worker/hot/bridge.py" "$root/operator/tools/hotbridge.py"
    fi
}
