#!/bin/sh
set -eu

mode=${FAKE_MODE:-normal}
request_count=0

if [ "$mode" = "startup_hang" ]; then
    sleep 300
fi

printf '\001\001READY\001\001\n'
printf 'STAT 0 0.0 0.0 1.0 0 0\n'
printf 'HWINFO 1 1.0 1.0 0 0.0 fixture|none\n'

while IFS=' ' read -r command request_id slot prompt_bytes max_tokens temperature top_p extension_bytes; do
    if [ "$command" = "CANCEL" ] || [ "$command" = "STOP" ]; then
        printf 'ERROR %s CANCELLED\n' "$request_id"
        continue
    fi
    if [ "$command" != "SUBMIT" ]; then
        exit 71
    fi
    IFS= read -r -N "$prompt_bytes" _payload || true
    IFS= read -r _terminator || true
    request_count=$((request_count + 1))

    case "$mode" in
        crash)
            exit 72
            ;;
        unknown)
            printf 'SURPRISE %s\n' "$request_id"
            ;;
        wrong_id)
            printf 'ACCEPT wrong 2\n'
            ;;
        data_before_accept)
            printf 'DATA %s 1\nx\n' "$request_id"
            ;;
        duplicate_accept)
            printf 'ACCEPT %s 2\n' "$request_id"
            printf 'ACCEPT %s 2\n' "$request_id"
            ;;
        bad_terminator)
            printf 'ACCEPT %s 2\n' "$request_id"
            printf 'DATA %s 1\nxX' "$request_id"
            ;;
        request_hang)
            printf 'ACCEPT %s 2\n' "$request_id"
            sleep 300
            ;;
        cancellable)
            printf 'ACCEPT %s 2\n' "$request_id"
            IFS=' ' read -r cancel_kind cancel_id
            if [ "$cancel_kind" = "CANCEL" ] && [ "$cancel_id" = "$request_id" ]; then
                printf 'DONE %s STAT 0 0.0 0.0 1.0 2 0 0\n' "$request_id"
            else
                exit 73
            fi
            ;;
        stderr_flood)
            i=0
            while [ "$i" -lt 1000 ]; do
                printf '0123456789abcdef' >&2
                i=$((i + 1))
            done
            printf 'ACCEPT %s 2\n' "$request_id"
            printf 'DONE %s STAT 0 0.0 0.0 1.0 2 0 0\n' "$request_id"
            ;;
        oversize_response)
            printf 'ACCEPT %s 2\n' "$request_id"
            printf 'DATA %s 4\nabcd\n' "$request_id"
            printf 'DATA %s 4\nefgh\n' "$request_id"
            printf 'DONE %s STAT 1 1.0 0.0 1.0 2 0 0\n' "$request_id"
            ;;
        invalid_utf8)
            printf 'ACCEPT %s 2\n' "$request_id"
            printf 'DATA %s 1\n\377\n' "$request_id"
            printf 'DONE %s STAT 1 1.0 0.0 1.0 2 0 0\n' "$request_id"
            ;;
        recoverable_error)
            if [ "$request_count" -eq 1 ]; then
                printf 'ERROR %s CONTEXT_EXCEEDED 9 8\n' "$request_id"
            else
                printf 'ACCEPT %s 2\n' "$request_id"
                printf 'DONE %s STAT 0 0.0 0.0 1.0 2 0 0\n' "$request_id"
            fi
            ;;
        env_check)
            if [ "${HOME+x}" = x ] || [ "${USER+x}" = x ]; then
                exit 75
            fi
            printf 'ACCEPT %s 2\n' "$request_id"
            printf 'DONE %s STAT 0 0.0 0.0 1.0 2 0 0\n' "$request_id"
            ;;
        network_check)
            if [ -e "${TMPDIR:-/tmp}/local-ai-colibri-test" ]; then
                exit 76
            fi
            if grep -Eq '(^|:)[[:space:]]*(eth|en|wl)' /proc/net/dev; then
                exit 77
            fi
            if (exec 9<>/dev/tcp/1.1.1.1/53) 2>/dev/null; then
                exit 78
            fi
            printf 'ACCEPT %s 2\n' "$request_id"
            printf 'DONE %s STAT 0 0.0 0.0 1.0 2 0 0\n' "$request_id"
            ;;
        sampling_check)
            [ "$temperature" = "1.000" ] || exit 79
            [ "$top_p" = "0.950" ] || exit 80
            printf 'ACCEPT %s 2\n' "$request_id"
            printf 'DONE %s STAT 0 0.0 0.0 1.0 2 0 0\n' "$request_id"
            ;;
        qualification_sequence)
            if [ "$request_count" -eq 1 ]; then
                [ "$temperature" = "0.000" ] || exit 84
                [ "$top_p" = "1.000" ] || exit 85
                case "$_payload" in
                    *'Respond with exactly the text LOCAL_MODEL_OK and nothing else.'*) ;;
                    *) exit 86 ;;
                esac
                response='Checked.</think>LOCAL_MODEL_OK<｜end▁of▁sentence｜>'
                completion_tokens=3
            elif [ "$request_count" -eq 2 ]; then
                [ "$temperature" = "0.000" ] || exit 87
                [ "$top_p" = "1.000" ] || exit 88
                case "$_payload" in
                    *'Reasoning Effort: Beyond maximum — exhaustive, relentless, and uncompromising.'*'"name": "record_local_probe"'*) ;;
                    *) exit 89 ;;
                esac
                response='I should submit the requested record.</think>

<｜DSML｜tool_calls>
<｜DSML｜invoke name="record_local_probe">
<｜DSML｜parameter name="status" string="true">ready</｜DSML｜parameter>
<｜DSML｜parameter name="sequence" string="false">17</｜DSML｜parameter>
</｜DSML｜invoke>
</｜DSML｜tool_calls><｜end▁of▁sentence｜>'
                completion_tokens=8
            else
                exit 90
            fi
            prompt_tokens=16
            response_bytes=${#response}
            printf 'ACCEPT %s %s\n' "$request_id" "$prompt_tokens"
            printf 'DATA %s %s\n%s\n' "$request_id" "$response_bytes" "$response"
            printf 'DONE %s STAT %s 2.0 50.0 1.25 %s 0 0\n' \
                "$request_id" "$completion_tokens" "$prompt_tokens"
            ;;
        deepseek_tool|deepseek_tool_stripped_eos|deepseek_max_effort|deepseek_invalid_tool|deepseek_length|deepseek_length_tool|stats_mismatch)
            if [ "$mode" = "deepseek_max_effort" ]; then
                [ "$temperature" = "0.000" ] || exit 81
                [ "$top_p" = "1.000" ] || exit 82
                case "$_payload" in
                    *'Reasoning Effort: Beyond maximum — exhaustive, relentless, and uncompromising.'*) ;;
                    *) exit 83 ;;
                esac
            fi
            case "$_payload" in
                *'<｜begin▁of▁sentence｜>'*'"name": "file_read"'*'<｜Assistant｜><think>') ;;
                *)
                    printf 'ERROR %s BAD_PROMPT\n' "$request_id"
                    continue
                    ;;
            esac
            case "$mode" in
                deepseek_tool|deepseek_max_effort|stats_mismatch)
                    response='I should inspect it.</think>

<｜DSML｜tool_calls>
<｜DSML｜invoke name="file_read">
<｜DSML｜parameter name="path" string="true">src/lib.rs</｜DSML｜parameter>
</｜DSML｜invoke>
</｜DSML｜tool_calls><｜end▁of▁sentence｜>'
                    completion_tokens=4
                    length_limited=0
                    ;;
                deepseek_tool_stripped_eos)
                    response='I should inspect it.</think>

<｜DSML｜tool_calls>
<｜DSML｜invoke name="file_read">
<｜DSML｜parameter name="path" string="true">src/lib.rs</｜DSML｜parameter>
</｜DSML｜invoke>
</｜DSML｜tool_calls>'
                    completion_tokens=4
                    length_limited=0
                    ;;
                deepseek_invalid_tool)
                    response='I should inspect it.</think>

<｜DSML｜tool_calls>
<｜DSML｜invoke name="file_read">
<｜DSML｜parameter name="unexpected" string="true">src/lib.rs</｜DSML｜parameter>
</｜DSML｜invoke>
</｜DSML｜tool_calls><｜end▁of▁sentence｜>'
                    completion_tokens=4
                    length_limited=0
                    ;;
                deepseek_length)
                    response='Enough reasoning.</think>partial answer'
                    completion_tokens=$max_tokens
                    length_limited=1
                    ;;
                deepseek_length_tool)
                    response='I should inspect it.</think>

<｜DSML｜tool_calls>
<｜DSML｜invoke name="file_read">
<｜DSML｜parameter name="path" string="true">src/lib.rs</｜DSML｜parameter>
</｜DSML｜invoke>
</｜DSML｜tool_calls>'
                    completion_tokens=$max_tokens
                    length_limited=1
                    ;;
            esac
            prompt_tokens=12
            if [ "$mode" = "stats_mismatch" ]; then
                done_prompt_tokens=13
            else
                done_prompt_tokens=$prompt_tokens
            fi
            response_bytes=${#response}
            printf 'ACCEPT %s %s\n' "$request_id" "$prompt_tokens"
            printf 'TOPK %s 1 -0.1 61\n' "$request_id"
            printf 'PERF %s 1.0 0.1 0.2 0.3 0.4 0.5 0.6\n' "$request_id"
            printf 'DATA %s %s\n%s\n' "$request_id" "$response_bytes" "$response"
            printf 'DONE %s STAT %s 2.0 50.0 1.25 %s %s 0\n' \
                "$request_id" "$completion_tokens" "$done_prompt_tokens" "$length_limited"
            ;;
        normal)
            printf 'ACCEPT %s 2\n' "$request_id"
            printf 'DATA %s 6\nhello \n' "$request_id"
            printf 'DATA %s 2\n\360\237\n' "$request_id"
            printf 'DATA %s 2\n\214\215\n' "$request_id"
            printf 'DONE %s STAT 2 4.0 50.0 1.25 2 0 0\n' "$request_id"
            printf 'PROF 0.5 2 2 0.1 0.0 0.2 0.0 0.0 2\n'
            ;;
        *)
            exit 74
            ;;
    esac
done
