# Sourced by the tests that look at what "setfiles -n -F -v" reports.

#
# canonical_context CONTEXT: print CONTEXT as the kernel returns it.
#
canonical_context() {
    {
        printf '%s' "$1" >&3 && tr -d '\0' <&3
    } 2> /dev/null 3<> /sys/fs/selinux/context
}

context_of() {
    LC_ALL=C ls -dZ "$1" 2>/dev/null | awk '{print $1}'
}

# distinct_context DIR: print a context that differs from that of DIR, as
# setfiles reports only what it would change, and that the policy knows, as
# setfiles validates it with SELinux enabled.
distinct_context() {
    current=$(context_of "$1")
    for candidate in "$(context_of /etc)" "$(context_of /usr/bin)" \
        "$(context_of /tmp)" system_u:object_r:etc_t:s0 \
        system_u:object_r:bin_t:s0; do
        case $candidate in
        "$current") continue ;;
        *:*:*) ;;
        *) continue ;;
        esac
        if [ -e /sys/fs/selinux/context ] &&
            ! printf '%s' "$candidate" 2>/dev/null >/sys/fs/selinux/context; then
            continue
        fi
        echo "$candidate"
        return 0
    done
    return 1
}

#
# host_limitation CONTEXT DIR: after setfiles has exited with $rc and the
# messages $output, print why the host keeps it from reporting that DIR would
# get CONTEXT.  Fail if there is no such reason, or if it cannot be verified
# without setfiles: then setfiles itself is at fault.
#
host_limitation() {
    if [ "$rc" -eq 0 ]; then
        # Without a policy, the kernel takes any context for that of itself.
        if [ -w /sys/fs/selinux/context ] &&
            canonical=$(canonical_context "$1") &&
            [ -n "$canonical" ] && [ "$canonical" != "$1" ]; then
            echo "the kernel replaces the context $1 by $canonical"
            return 0
        fi
        # With SELinux enabled, file systems without labels are left out.
        [ -z "$output" ] && [ -e /sys/fs/selinux/enforce ] &&
            options=$(findmnt -n -o OPTIONS -T "$2") &&
            [ -n "$options" ] || return 1
        case ",$options," in
            *,seclabel,*) return 1 ;;
        esac
        echo "the file system of $2 has no labels"
        return 0
    fi
    case $output in
        *"has invalid context $1"*)
            # With SELinux enabled, the policy has to know the context.
            [ -w /sys/fs/selinux/context ] &&
                ! printf '%s' "$1" 2> /dev/null > /sys/fs/selinux/context ||
                return 1
            echo "the policy of this host has no context $1"
            ;;
        *"Could not set context for $2:  Operation not supported"*)
            LC_ALL=C getfattr -h -n security.selinux "$2" 2>&1 |
                grep -q 'Operation not supported' || return 1
            echo "the file system of $2 does not support labels"
            ;;
        *) return 1 ;;
    esac
}

#
# probe_setfiles CONTEXT DIR COMMAND...: run setfiles and check that it
# reports that DIR would get CONTEXT.  Skip the test if it does not because of
# a limitation of the host, and fail it for any other reason, for example if
# setfiles cannot be run.
#
probe_setfiles() {
    context=$1
    dir=$2
    shift 2
    rc=0
    output=$(LC_ALL=C "$@" 2>&1) || rc=$?
    if [ "$rc" -eq 0 ]; then
        case $output in
            *"Would relabel $dir from "*" to $context"*) return 0 ;;
        esac
    fi
    printf '%s\n' "$output"
    if reason=$(host_limitation "$context" "$dir"); then
        echo "SKIP: $reason"
        exit 0
    fi
    echo "FAIL: $* exits with $rc and does not report $dir" >&2
    exit 1
}
