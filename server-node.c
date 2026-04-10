#include "contiki.h"
#include "coap-engine.h"
#include "sys/log.h"
#include "sys/node-id.h"
#include "iot-log.h"
#include <stdio.h>
#include <string.h>

#define LOG_MODULE "SERVER"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(server_process, "Smart house CoAP server");
AUTOSTART_PROCESSES(&server_process);

static char device_state[128] = "door=closed,light=off,temp=24";
static char last_saved[192] = "none";
// static char last_capture_id[32] = "";

static unsigned long req_window_start = 0;
static unsigned int req_count_window = 0;
static unsigned int invalid_uri_window = 0;

static void reset_window_if_needed(void) {
  if(req_window_start == 0) req_window_start = clock_seconds();

  if(clock_seconds() - req_window_start >= 10) {
    if(req_count_window > 25) {
      FlowFeatures f;
      profile_flood(&f);
      printf("timestamp=");
      {
        char ts[32];
        build_timestamp(ts, sizeof(ts));
        printf("%s ", ts);
      }
      printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=http transport=tcp event=burst_detected method=POST uri=/logs/save request_size=0 response_size=12 status=429 req_count_10s=%u ",
             clock_seconds(), node_ip(10), server_ip(), node_id, req_count_window);
      print_features(&f);
      printf("\n");
    }

    if(invalid_uri_window >= 3) {
      FlowFeatures f;
      profile_scan(&f);
      printf("timestamp=");
      {
        char ts[32];
        build_timestamp(ts, sizeof(ts));
        printf("%s ", ts);
      }
      printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=http transport=tcp event=scan_suspected method=GET uri=/admin request_size=0 response_size=9 status=404 invalid_uri_count_10s=%u ",
             clock_seconds(), node_ip(11), server_ip(), node_id, invalid_uri_window);
      print_features(&f);
      printf("\n");
    }

    req_window_start = clock_seconds();
    req_count_window = 0;
    invalid_uri_window = 0;
  }
}

static void track_request(const char *method, const char *uri, const uint8_t *payload, int len) {
  FlowFeatures f;
  profile_coap_sensor(&f);

  req_count_window++;
  reset_window_if_needed();

  printf("timestamp=");
  {
    char ts[32];
    build_timestamp(ts, sizeof(ts));
    printf("%s ", ts);
  }
  printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=coap_recv method=%s uri=%s request_size=%d response_size=0 status=200 payload=%.*s ",
         clock_seconds(),
         extract_src_ip_from_payload((const char *)payload),
         server_ip(),
         node_id,
         method,
         uri,
         len,
         len > 0 ? len : 0,
         payload ? (const char *)payload : "");
  print_features(&f);
  printf("\n");
}

static void res_get_state_handler(coap_message_t *request, coap_message_t *response,
                                  uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
  int len;
  FlowFeatures f;
  profile_coap_sensor(&f);
  (void)request; (void)offset;

  len = snprintf((char *)buffer, preferred_size, "%s", device_state);
  coap_set_header_content_format(response, TEXT_PLAIN);
  coap_set_payload(response, buffer, len);

  printf("timestamp=");
  {
    char ts[32];
    build_timestamp(ts, sizeof(ts));
    printf("%s ", ts);
  }
  printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=read_ok method=GET uri=/device/state request_size=0 response_size=%d status=200 state=%s ",
         clock_seconds(), server_ip(), server_ip(), node_id, len, device_state);
  print_features(&f);
  printf("\n");
}

static void res_post_logs_handler(coap_message_t *request, coap_message_t *response,
                                  uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
  const uint8_t *payload = NULL;
  int len;
  int copy_len;
  FlowFeatures f;

  (void)buffer; (void)preferred_size; (void)offset;

  len = coap_get_payload(request, &payload);
  track_request("POST", "/logs/save", payload, len);

  if(len <= 0 || payload == NULL) {
    profile_malformed(&f);
    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=save_fail method=POST uri=/logs/save request_size=0 response_size=14 status=400 reason=empty_payload ",
           clock_seconds(), "10.10.1.250", server_ip(), node_id);
    print_features(&f);
    printf("\n");

    coap_set_status_code(response, BAD_REQUEST_4_00);
    coap_set_payload(response, "empty payload", 13);
    return;
  }

  copy_len = len < (int)(sizeof(last_saved) - 1) ? len : (int)(sizeof(last_saved) - 1);
  memcpy(last_saved, payload, copy_len);
  last_saved[copy_len] = '\0';

  if(strstr(last_saved, "action=replay_attempt") != NULL) {
    profile_replay(&f);
    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=subghz transport=rf event=replay_detected method=POST uri=/logs/save request_size=%d response_size=8 status=409 record=%s ",
           clock_seconds(), extract_src_ip_from_payload(last_saved), server_ip(), node_id, len, last_saved);
    print_features(&f);
    printf("\n");

    coap_set_status_code(response, BAD_REQUEST_4_00);
    coap_set_payload(response, "replay", 6);
    return;
  }

  if(strstr(last_saved, "device=") == NULL || strstr(last_saved, "node=") == NULL || strstr(last_saved, "seq=") == NULL) {
    profile_malformed(&f);
    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=save_fail method=POST uri=/logs/save request_size=%d response_size=14 status=400 reason=invalid_format ",
           clock_seconds(), extract_src_ip_from_payload(last_saved), server_ip(), node_id, len);
    print_features(&f);
    printf("\n");

    coap_set_status_code(response, BAD_REQUEST_4_00);
    coap_set_payload(response, "invalid format", 14);
    return;
  }

  profile_coap_sensor(&f);
  printf("timestamp=");
  {
    char ts[32];
    build_timestamp(ts, sizeof(ts));
    printf("%s ", ts);
  }
  printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=save_ok method=POST uri=/logs/save request_size=%d response_size=5 status=201 record=%s ",
         clock_seconds(), extract_src_ip_from_payload(last_saved), server_ip(), node_id, len, last_saved);
  print_features(&f);
  printf("\n");

  coap_set_status_code(response, CREATED_2_01);
  coap_set_payload(response, "saved", 5);
}

static void res_put_state_handler(coap_message_t *request, coap_message_t *response,
                                  uint8_t *buffer, uint16_t preferred_size, int32_t *offset)
{
  const uint8_t *payload = NULL;
  int len;
  FlowFeatures f;
  (void)buffer; (void)preferred_size; (void)offset;

  len = coap_get_payload(request, &payload);
  track_request("PUT", "/device/state", payload, len);

  if(len <= 0 || payload == NULL) {
    profile_malformed(&f);
    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=update_fail method=PUT uri=/device/state request_size=0 response_size=14 status=400 reason=empty_payload ",
           clock_seconds(), "10.10.1.250", server_ip(), node_id);
    print_features(&f);
    printf("\n");

    coap_set_status_code(response, BAD_REQUEST_4_00);
    coap_set_payload(response, "empty payload", 13);
    return;
  }

  if(strstr((const char *)payload, "unauthorized=1") != NULL) {
    profile_malformed(&f);
    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=unauthorized_update method=PUT uri=/device/state request_size=%d response_size=12 status=401 payload=%.*s ",
           clock_seconds(), extract_src_ip_from_payload((const char *)payload), server_ip(), node_id,
           len, len, (const char *)payload);
    print_features(&f);
    printf("\n");

    coap_set_status_code(response, UNAUTHORIZED_4_01);
    coap_set_payload(response, "unauthorized", 12);
    return;
  }

  strncpy(device_state, (const char *)payload, sizeof(device_state) - 1);
  device_state[sizeof(device_state) - 1] = '\0';

  profile_coap_sensor(&f);
  printf("timestamp=");
  {
    char ts[32];
    build_timestamp(ts, sizeof(ts));
    printf("%s ", ts);
  }
  printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=update_ok method=PUT uri=/device/state request_size=%d response_size=7 status=204 new=%s ",
         clock_seconds(), extract_src_ip_from_payload((const char *)payload), server_ip(), node_id, len, device_state);
  print_features(&f);
  printf("\n");

  coap_set_status_code(response, CHANGED_2_04);
  coap_set_payload(response, "updated", 7);
}

RESOURCE(res_device_state,
         "title=\"device state\";rt=\"text\"",
         res_get_state_handler, NULL, res_put_state_handler, NULL);

RESOURCE(res_logs_save,
         "title=\"save logs\";rt=\"text\"",
         NULL, res_post_logs_handler, NULL, NULL);

PROCESS_THREAD(server_process, ev, data)
{
  PROCESS_BEGIN();

  coap_engine_init();
  coap_activate_resource(&res_device_state, "device/state");
  coap_activate_resource(&res_logs_save, "logs/save");

  while(1) {
    PROCESS_WAIT_EVENT();
    reset_window_if_needed();
  }

  PROCESS_END();
}
