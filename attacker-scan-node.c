#include "contiki.h"
#include "sys/log.h"
#include "iot-log.h"

#define LOG_MODULE "SCAN"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(attacker_scan_process, "Scan attacker");
AUTOSTART_PROCESSES(&attacker_scan_process);

PROCESS_THREAD(attacker_scan_process, ev, data)
{
  static struct etimer timer;
  static int seq = 0;
  static const char *targets[] = {"/device/state", "/logs/save", "/admin", "/debug", "/config"};
  static int i = 0;
  FlowFeatures f;

  PROCESS_BEGIN();
  etimer_set(&timer, 8 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    seq++;
    profile_scan(&f);

    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=http transport=tcp event=uri_probe method=GET uri=%s request_size=0 response_size=0 status=202 device_type=attacker_scan temp_c=0 humidity_pct=0 battery=0 power_w=0 lock_state=none brightness=0 host=iot-gateway.local user_agent=masscan-sim/1.0 capture_id=none replay_count=0 requires_auth=false seq=%d ",
           clock_seconds(), node_ip(node_id), server_ip(), node_id, targets[i], seq);
    print_features(&f);
    printf("\n");

    i = (i + 1) % 5;
    etimer_reset(&timer);
  }

  PROCESS_END();
}
