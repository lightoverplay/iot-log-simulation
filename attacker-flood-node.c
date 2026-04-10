#include "contiki.h"
#include "sys/log.h"
#include "iot-log.h"

#define LOG_MODULE "FLOOD"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(attacker_flood_process, "Flood attacker");
AUTOSTART_PROCESSES(&attacker_flood_process);

PROCESS_THREAD(attacker_flood_process, ev, data)
{
  static struct etimer timer;
  static int seq = 0;
  FlowFeatures f;

  PROCESS_BEGIN();
  etimer_set(&timer, 0.017 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    seq++;
    profile_flood(&f);

    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=http transport=tcp event=flood_send method=POST uri=/logs/save request_size=52 response_size=0 status=202 device_type=attacker_flood temp_c=0 humidity_pct=0 battery=0 power_w=0 lock_state=none brightness=0 host=iot-gateway.local user_agent=bot-sim/2.1 capture_id=none replay_count=0 requires_auth=false seq=%d ",
           clock_seconds(), node_ip(node_id), server_ip(), node_id, seq);
    print_features(&f);
    printf("\n");

    etimer_reset(&timer);
  }

  PROCESS_END();
}
