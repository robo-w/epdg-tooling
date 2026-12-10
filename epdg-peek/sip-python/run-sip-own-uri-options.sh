#!/bin/dash
set -eu -o pipefail

FMT_RED='\033[1;31m'
FMT_GREEN='\033[1;32m'
FMT_YELLOW='\033[1;33m'
FMT_CYAN='\033[1;36m'
FMT_RESET='\033[0m'

NETNS_PREFIX="ip netns exec ims"
AUTH_STATE_FILE="${AUTH_STATE_FILE:-/root/auth_state.json}"
RESPONDER_LOG_FILE="${DATA_OUTPUT_DIR}/logs/${CONTAINER_START_TS}_${EPDG_MCC}_${EPDG_MNC}_sip-responder.log"
SENDER_LOG_FILE="${DATA_OUTPUT_DIR}/logs/${CONTAINER_START_TS}_${EPDG_MCC}_${EPDG_MNC}_sip-sender.log"
RESPONDER_PID=""

TC_NAME="sip-own-uri-options"

log_to_stats_file() {
  echo "${CONTAINER_START_TS},$(date -In | sed -e 's/,/./'),${EPDG_MCC},${EPDG_MNC},${EPDG_IP},\"$1\",\"$2\",\"$3\"" >> "${TESTRUN_STATS_FILE}"
}

cleanup() {
  if [ -n "${RESPONDER_PID}" ] && kill -0 "${RESPONDER_PID}" 2>/dev/null; then
    kill "${RESPONDER_PID}" || true
    wait "${RESPONDER_PID}" || true
  fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if ! OWN_URI=$(jq -r '.registration["own-uris"][0] // empty | sub("^<"; "") | sub(">$"; "")' "${AUTH_STATE_FILE}"); then
  echo "${FMT_RED}Failed to read the own URI from '${AUTH_STATE_FILE}'.${FMT_RESET}"
  exit 1
fi
if [ -z "${OWN_URI}" ]; then
  echo "${FMT_RED}No own URI found in '${AUTH_STATE_FILE}'.${FMT_RESET}"
  exit 1
fi

log_to_stats_file "${TC_NAME}" "${IMS_PCSCF_IP}" "${OWN_URI}"

RESPONDER_LOG_SIZE=0
if [ -f "${RESPONDER_LOG_FILE}" ]; then
  RESPONDER_LOG_SIZE=$(wc -c < "${RESPONDER_LOG_FILE}")
fi

${NETNS_PREFIX} python3 /root/sip-python/sip_responder.py \
    --auth-file "${AUTH_STATE_FILE}" \
    2>> "${RESPONDER_LOG_FILE}" &
RESPONDER_PID=$!

sleep 1
if ! kill -0 "${RESPONDER_PID}" 2>/dev/null; then
  echo "${FMT_RED}SIP responder failed to start. Check '${RESPONDER_LOG_FILE}'.${FMT_RESET}"
  exit 1
fi

echo "\n${FMT_CYAN}Testing SIP OPTIONS to own URI '${OWN_URI}'...${FMT_RESET}"
echo -n "  Sending OPTIONS request... "
SENDER_LOG_SIZE=0
if [ -f "${SENDER_LOG_FILE}" ]; then
  SENDER_LOG_SIZE=$(wc -c < "${SENDER_LOG_FILE}")
fi
SENDER_STATUS=success
if SENDER_RESPONSE=$(${NETNS_PREFIX} python3 /root/sip-python/sip_sender.py \
    --target "${OWN_URI}" \
    --method OPTIONS \
    --auth-file "${AUTH_STATE_FILE}" \
    2>> "${SENDER_LOG_FILE}"); then
  echo "${FMT_GREEN}Received a SIP response${FMT_RESET}"
#  printf '%s\n' "${SENDER_RESPONSE}" # Print full response for debugging
else
  SENDER_RESPONSE=""
  SENDER_STATUS=failed
  echo "${FMT_RED}OPTIONS request failed. Check '${SENDER_LOG_FILE}'.${FMT_RESET}"
fi

RESPONSE_LINE=$(printf '%s\n' "${SENDER_RESPONSE}" | sed -n '1{s/\r$//;p;}')
if [ -z "${RESPONSE_LINE}" ]; then
  RESPONSE_LINE="[no_response]"
fi

log_to_stats_file "${TC_NAME}" "response-line" "${RESPONSE_LINE}"

# Check whether the OPTIONS request was forwarded
if [ -r "${RESPONDER_LOG_FILE}" ] &&
  tail -c "+$((RESPONDER_LOG_SIZE + 1))" "${RESPONDER_LOG_FILE}" |
    grep -q 'Received SIP OPTIONS request'; then
  OPTIONS_REQUEST_FORWARDED="request_forwarded_to_target"
else
  OPTIONS_REQUEST_FORWARDED="no_forwarded_request_received"
fi
log_to_stats_file "${TC_NAME}" "options_forwarding" "${OPTIONS_REQUEST_FORWARDED}"

if [ "${OPTIONS_REQUEST_FORWARDED}" = "request_forwarded_to_target" ]; then
  echo "  ${FMT_YELLOW}OPTIONS request was forwarded to the target URI.${FMT_RESET}"

  # Check whether the custom header was forwarded from sender to responder
  if [ -r "${RESPONDER_LOG_FILE}" ] &&
    tail -c "+$((RESPONDER_LOG_SIZE + 1))" "${RESPONDER_LOG_FILE}" |
      grep -Eiq '^[[:space:]]*X-Fairy-Magic:'; then
    echo "  ${FMT_YELLOW}Custom header was forwarded to remote party!${FMT_RESET}"
    FAIRY_MAGIC_RESULT="exposed"
  else
    FAIRY_MAGIC_RESULT="filtered"
  fi

  # Check whether the custom header was forwarded from responder to sender
  if printf '%s\n' "${SENDER_RESPONSE}" | grep -Eiq '^[[:space:]]*X-Nothing-To-See-Here:'; then
    echo "  ${FMT_YELLOW}Custom header of the remote party was forwarded in the response!${FMT_RESET}"
    NOTHING_TO_SEE_RESULT="exposed"
  else
    NOTHING_TO_SEE_RESULT="filtered"
  fi

  # Check whether the User-Agent header was forwarded from sender to responder
  if [ -r "${RESPONDER_LOG_FILE}" ] &&
    tail -c "+$((RESPONDER_LOG_SIZE + 1))" "${RESPONDER_LOG_FILE}" |
      grep -Eiq '^[[:space:]]*User-Agent: PythonSipSender/38.0'; then
    echo "  ${FMT_YELLOW}User-Agent header was forwarded to remote party!${FMT_RESET}"
    USER_AGENT_REQUEST_FORWARDED="exposed"
  else
    USER_AGENT_REQUEST_FORWARDED="filtered"
  fi

  # Check whether the User-Agent header was forwarded from responder to requester
  if printf '%s\n' "${SENDER_RESPONSE}" | grep -Eiq '^[[:space:]]*User-Agent: ChattyCuckoo/9.3'; then
    echo "  ${FMT_YELLOW}User-Agent header of the remote party was forwarded in the response!${FMT_RESET}"
    USER_AGENT_RESPONSE_FORWARDED="exposed"
  else
    USER_AGENT_RESPONSE_FORWARDED="filtered"
  fi

  # Check whether the Server header was forwarded from responder to sender
  if printf '%s\n' "${SENDER_RESPONSE}" | grep -Eiq '^[[:space:]]*Server: ChattyCuckoo/5.1'; then
    echo "  ${FMT_YELLOW}Server header of the remote party was forwarded in the response!${FMT_RESET}"
    SERVER_RESPONSE_FORWARDED="exposed"
  else
    SERVER_RESPONSE_FORWARDED="filtered"
  fi

  # Check whether the Session-ID received by the responder matches the sender's value
  SENDER_SESSION_ID=""
  RESPONDER_SESSION_ID=""
  if [ -r "${SENDER_LOG_FILE}" ]; then
    SENDER_SESSION_ID=$(tail -c "+$((SENDER_LOG_SIZE + 1))" "${SENDER_LOG_FILE}" |
      awk 'tolower($1) == "session-id:" { sub(/^[^:]*:[[:space:]]*/, ""); sub(/\r$/, ""); print; exit }')
  fi
  if [ -r "${RESPONDER_LOG_FILE}" ]; then
    RESPONDER_SESSION_ID=$(tail -c "+$((RESPONDER_LOG_SIZE + 1))" "${RESPONDER_LOG_FILE}" |
      awk 'tolower($1) == "session-id:" { sub(/^[^:]*:[[:space:]]*/, ""); sub(/\r$/, ""); print; exit }')
  fi
  if [ -n "${SENDER_SESSION_ID}" ] && [ "${SENDER_SESSION_ID}" = "${RESPONDER_SESSION_ID}" ]; then
    SESSION_ID_REQUEST_FORWARDED="exposed"
  elif [ -n "${SENDER_SESSION_ID}" ] && [ -n "${RESPONDER_SESSION_ID}" ]; then
    SESSION_ID_REQUEST_FORWARDED="mismatch"
  else
    SESSION_ID_REQUEST_FORWARDED="filtered"
  fi

  # Check whether the Location Information was forwarded from sender to responder
  if [ -r "${RESPONDER_LOG_FILE}" ] &&
    tail -c "+$((RESPONDER_LOG_SIZE + 1))" "${RESPONDER_LOG_FILE}" |
      grep -q 'cell-info-age=31'; then
    echo "  ${FMT_RED}Cellular-Network-Info header was forwarded to remote party (location information)!${FMT_RESET}"
    CELL_INFO_REQUEST_FORWARDED="exposed"
  else
    CELL_INFO_REQUEST_FORWARDED="filtered"
  fi

  # Check whether the Location Information was forwarded from responder to sender
  if printf '%s\n' "${SENDER_RESPONSE}" | grep -q 'cell-info-age=58'; then
    CELL_INFO_RESPONSE_FORWARDED="exposed"
    echo "  ${FMT_RED}Cellular-Network-Info header was forwarded in the response (location information)!${FMT_RESET}"
  else
    CELL_INFO_RESPONSE_FORWARDED="filtered"
  fi
else
  echo "  ${FMT_GREEN}OPTIONS request was NOT forwarded to the target URI.${FMT_RESET}"
    FAIRY_MAGIC_RESULT="not_applicable"
    NOTHING_TO_SEE_RESULT="not_applicable"
    USER_AGENT_REQUEST_FORWARDED="not_applicable"
    USER_AGENT_RESPONSE_FORWARDED="not_applicable"
    SERVER_RESPONSE_FORWARDED="not_applicable"
    SESSION_ID_REQUEST_FORWARDED="not_applicable"
    CELL_INFO_REQUEST_FORWARDED="not_applicable"
    CELL_INFO_RESPONSE_FORWARDED="not_applicable"
fi


log_to_stats_file "${TC_NAME}" "custom_header_forwarded_in_request" "${FAIRY_MAGIC_RESULT}"
log_to_stats_file "${TC_NAME}" "custom_header_forwarded_in_response" "${NOTHING_TO_SEE_RESULT}"
log_to_stats_file "${TC_NAME}" "user_agent_forwarded_in_request" "${USER_AGENT_REQUEST_FORWARDED}"
log_to_stats_file "${TC_NAME}" "user_agent_forwarded_in_response" "${USER_AGENT_RESPONSE_FORWARDED}"
log_to_stats_file "${TC_NAME}" "server_header_forwarded_in_response" "${SERVER_RESPONSE_FORWARDED}"
log_to_stats_file "${TC_NAME}" "session_id_forwarded_in_request" "${SESSION_ID_REQUEST_FORWARDED}"
log_to_stats_file "${TC_NAME}" "cell_info_location_forwarded_in_request" "${CELL_INFO_REQUEST_FORWARDED}"
log_to_stats_file "${TC_NAME}" "cell_info_location_forwarded_in_response" "${CELL_INFO_RESPONSE_FORWARDED}"

echo -n "  Stopping SIP responder... "
cleanup
RESPONDER_PID=""
echo "${FMT_GREEN}Done${FMT_RESET}"

if [ "${SENDER_STATUS}" != "success" ]; then
  exit 1
fi
