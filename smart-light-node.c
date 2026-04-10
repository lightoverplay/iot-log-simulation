#include "contiki.h"
#include "sys/log.h"
#include "iot-log.h"

#define LOG_MODULE "LIGHT"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(light_process, "Smart light");
AUTOSTART_PROCESSES(&light_process);

PROCESS_THREAD(light_process, ev, data)
{
  static struct etimer timer;
  static int seq = 5000;
  static int on = 0;
  static int brightness = 0;
  FlowFeatures f;

  PROCESS_BEGIN();
  etimer_set(&timer, 20 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    seq++;
    on = !on;
    brightness = on ? 70 : 0;
    profile_coap_sensor(&f);

    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=coap transport=udp event=state_change method=PUT uri=/device/state request_size=58 response_size=0 status=202 device_type=smart_light temp_c=0 humidity_pct=0 battery=0 power_w=0 lock_state=none brightness=%d power_state=%s capture_id=none replay_count=0 requires_auth=false seq=%d ",
           clock_seconds(), node_ip(node_id), server_ip(), node_id,
           brightness, on ? "on" : "off", seq);
    print_features(&f);
    printf("\n");

    etimer_reset(&timer);
  }

  PROCESS_END();
}
