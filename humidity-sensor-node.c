#include "contiki.h"
#include "sys/log.h"
#include "iot-log.h"

#define LOG_MODULE "HUMID"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(humidity_sensor_process, "Humidity sensor");
AUTOSTART_PROCESSES(&humidity_sensor_process);

PROCESS_THREAD(humidity_sensor_process, ev, data)
{
  static struct etimer timer;
  static int seq = 2000;
  static int humidity = 60;
  static int battery = 90;
  FlowFeatures f;

  PROCESS_BEGIN();
  etimer_set(&timer, 18 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    seq++;
    humidity = 60 + (seq % 8);
    if(battery > 0) battery--;

    profile_coap_sensor(&f);

    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=telemetry method=POST uri=/logs/save request_size=52 response_size=0 status=202 device_type=humidity_sensor temp_c=0 humidity_pct=%d battery=%d power_w=0 lock_state=none brightness=0 capture_id=none replay_count=0 requires_auth=false seq=%d ",
           clock_seconds(), node_ip(node_id), server_ip(), node_id, humidity, battery, seq);
    print_features(&f);
    printf("\n");

    etimer_reset(&timer);
  }

  PROCESS_END();
}
