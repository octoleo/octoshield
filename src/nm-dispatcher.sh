#!/bin/bash -p
# SPDX-License-Identifier: Apache-2.0
# Events can arrive late. Recheck live activations without trusting the event's
# interface, connection properties or environment.
[[ $# == 2 ]] || exit 0
case "$2" in
    pre-down | down | pre-up | up)
        exec -c /usr/local/lib/octoshield/src/status-daemon --network-change
        ;;
esac
