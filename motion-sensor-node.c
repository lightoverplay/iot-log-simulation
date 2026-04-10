#include "contiki.h"
#include "sys/log.h"
#include "iot-log.h"

#define LOG_MODULE "MOTION"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(motion_sensor_process, "Motion sensor");
AUTOSTART_PROCESSES(&motion_sensor_process);

PROCESS_THREAD(motion_sensor_process, ev, data)
{
  static struct etimer timer;
  static int seq = 3000;
  static int motion = 0;
  FlowFeatures f;

  PROCESS_BEGIN();
  etimer_set(&timer, 12 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    seq++;
    motion = !motion;

    if(motion) {
      profile_motion_burst(&f);
    } else {
      profile_coap_sensor(&f);
    }

    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=%s method=POST uri=/logs/save request_size=45 response_size=0 status=202 device_type=motion_sensor temp_c=0 humidity_pct=0 battery=87 power_w=0 lock_state=none brightness=0 motion_state=%s capture_id=none replay_count=0 requires_auth=false seq=%d ",
           clock_seconds(), node_ip(node_id), server_ip(), node_id,
           motion ? "motion_detected" : "heartbeat",
           motion ? "motion" : "idle",
           seq);
    print_features(&f);
    printf("\n");

    etimer_reset(&timer);
  }

  PROCESS_END();
}
