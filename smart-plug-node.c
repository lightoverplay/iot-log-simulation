#include "contiki.h"
#include "sys/log.h"
#include "iot-log.h"

#define LOG_MODULE "PLUG"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(plug_process, "Smart plug");
AUTOSTART_PROCESSES(&plug_process);

PROCESS_THREAD(plug_process, ev, data)
{
  static struct etimer timer;
  static int seq = 7000;
  static int power_w = 140;
  FlowFeatures f;

  PROCESS_BEGIN();
  etimer_set(&timer, 16 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    seq++;
    power_w = 140 + (seq % 8) * 3;
    profile_mqtt_plug(&f);

    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=mqtt transport=tcp event=publish method=PUBLISH uri=none request_size=43 response_size=0 status=202 device_type=smart_plug temp_c=0 humidity_pct=0 battery=0 power_w=%d lock_state=none brightness=0 mqtt_topic=home/kitchen/smartplug/power mqtt_qos=1 mqtt_client_id=plug-07 capture_id=none replay_count=0 requires_auth=false seq=%d ",
           clock_seconds(), node_ip(node_id), server_ip(), node_id, power_w, seq);
    print_features(&f);
    printf("\n");

    etimer_reset(&timer);
  }

  PROCESS_END();
}
