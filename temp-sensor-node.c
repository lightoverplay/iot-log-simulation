#include "contiki.h"
#include "sys/log.h"
#include "iot-log.h"

#define LOG_MODULE "TEMP"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(temp_sensor_process, "Temp sensor");
AUTOSTART_PROCESSES(&temp_sensor_process);

PROCESS_THREAD(temp_sensor_process, ev, data)
{
  static struct etimer timer;
  static int seq = 1000;
  static int battery = 100;
  static int temp_c = 24;
  FlowFeatures f;

  PROCESS_BEGIN();
  etimer_set(&timer, 15 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    seq++;
    temp_c = 24 + (seq % 7);
    if(battery > 0) battery--;

    profile_coap_sensor(&f);

    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=telemetry method=POST uri=/logs/save request_size=49 response_size=0 status=202 device_type=temp_sensor temp_c=%d humidity_pct=0 battery=%d power_w=0 lock_state=none brightness=0 capture_id=none replay_count=0 requires_auth=false seq=%d ",
           clock_seconds(), node_ip(node_id), server_ip(), node_id, temp_c, battery, seq);
    print_features(&f);
    printf("\n");

    etimer_reset(&timer);
  }

  PROCESS_END();
}
