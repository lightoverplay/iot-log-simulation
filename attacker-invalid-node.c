#include "contiki.h"
#include "sys/log.h"
#include "iot-log.h"

#define LOG_MODULE "INVALID"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(attacker_invalid_process, "Invalid attacker");
AUTOSTART_PROCESSES(&attacker_invalid_process);

PROCESS_THREAD(attacker_invalid_process, ev, data)
{
  static struct etimer timer;
  static int seq = 0;
  static int phase = 0;
  FlowFeatures f;

  PROCESS_BEGIN();
  etimer_set(&timer, 11 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    seq++;
    profile_malformed(&f);

    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }

    if(phase == 0) {
      printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=invalid_payload method=POST uri=/logs/save request_size=26 response_size=0 status=202 device_type=attacker_invalid temp_c=999 humidity_pct=0 battery=0 power_w=0 lock_state=none brightness=0 reason=missing_device capture_id=none replay_count=0 requires_auth=false seq=%d ",
             clock_seconds(), node_ip(node_id), server_ip(), node_id, seq);
    } else {
      printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=unauthorized_put method=PUT uri=/device/state request_size=69 response_size=0 status=202 device_type=attacker_invalid temp_c=0 humidity_pct=0 battery=0 power_w=0 lock_state=unlocked brightness=0 unauthorized=1 capture_id=none replay_count=0 requires_auth=false seq=%d ",
             clock_seconds(), node_ip(node_id), server_ip(), node_id, seq);
    }

    print_features(&f);
    printf("\n");

    phase = !phase;
    etimer_reset(&timer);
  }

  PROCESS_END();
}
