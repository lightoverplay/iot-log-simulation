#include "contiki.h"
#include "sys/log.h"
#include "iot-log.h"

#define LOG_MODULE "LOCK"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(lock_process, "Smart lock");
AUTOSTART_PROCESSES(&lock_process);

PROCESS_THREAD(lock_process, ev, data)
{
  static struct etimer timer;
  static int seq = 4000;
  static int locked = 1;
  FlowFeatures f;

  PROCESS_BEGIN();
  etimer_set(&timer, 25 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    seq++;
    locked = !locked;
    profile_coap_sensor(&f);

    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=state_change method=PUT uri=/device/state request_size=54 response_size=0 status=202 device_type=smart_lock temp_c=0 humidity_pct=0 battery=76 power_w=0 lock_state=%s brightness=0 capture_id=none replay_count=0 requires_auth=false seq=%d ",
           clock_seconds(), node_ip(node_id), server_ip(), node_id,
           locked ? "locked" : "unlocked",
           seq);
    print_features(&f);
    printf("\n");

    etimer_reset(&timer);
  }

  PROCESS_END();
}
