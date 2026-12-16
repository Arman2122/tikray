#!/usr/bin/env bash
# Retry just the immutable local image that failed. A registry can report
# "unknown blob" while accepting layers of a multi-platform release.
set -euo pipefail
image=${1:?expected a tagged release image}
for attempt in 1 2 3 4; do
    if diagnostic=$(docker push "$image" 2>&1); then
        echo "Published $image"
        exit 0
    fi
    # Do not log raw diagnostics, which may contain signed registry URLs.
    case ${diagnostic,,} in
        *denied*|*forbidden*|*unauthorized*) break ;;
        *"unknown blob"*|*"blob unknown"*|*"timeout"*|*"timed out"*|*"unexpected eof"*|*"connection reset"*|*"500 internal server error"*|*"502 bad gateway"*|*"503 service unavailable"*|*"504 gateway timeout"*)
            if (( attempt == 4 )); then break; fi
            delay=$((5 << (attempt-1)))
            echo "Transient registry failure for $image. Retrying in ${delay}s."
            sleep "$delay"
            ;;
        *) break ;;
    esac
done
echo "::error::Failed to publish $image after $attempt attempt(s)" >&2
exit 1
