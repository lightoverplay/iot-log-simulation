#include "contiki.h"
#include "sys/log.h"
#include "iot-log.h"

#define LOG_MODULE "REPLAY"
#define LOG_LEVEL LOG_LEVEL_INFO

PROCESS(attacker_replay_process, "Replay attacker");
AUTOSTART_PROCESSES(&attacker_replay_process);

PROCESS_THREAD(attacker_replay_process, ev, data)
{
  static struct etimer timer;
  static int seq = 0;
  static int replay_count = 0;
  FlowFeatures f;

  PROCESS_BEGIN();
  etimer_set(&timer, 9 * CLOCK_SECOND);

  while(1) {
    PROCESS_WAIT_EVENT_UNTIL(etimer_expired(&timer));

    seq++;
    replay_count++;
    profile_replay(&f);

    printf("timestamp=");
    {
      char ts[32];
      build_timestamp(ts, sizeof(ts));
      printf("%s ", ts);
    }
    printf("sim_ts=%lu src_ip=%s dest_ip=%s node=%u protocol=subghz transport=rf event=replay_attempt method=POST uri=/logs/save request_size=96 response_size=0 status=202 device_type=attacker_replay temp_c=0 humidity_pct=0 battery=0 power_w=0 lock_state=none brightness=0 rf_band=433.92 modulation=ook target_name=smart_socket capture_id=rf-001 replay_count=%d requires_auth=false seq=%d ",
           clock_seconds(), node_ip(node_id), server_ip(), node_id, replay_count, seq);
    print_features(&f);
    printf("\n");

    etimer_reset(&timer);
  }

  PROCESS_END();
}
