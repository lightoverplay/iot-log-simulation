#ifndef IOT_LOG_H_
#define IOT_LOG_H_

#include "contiki.h"
#include "sys/node-id.h"
#include "lib/random.h"
#include <stdio.h>
#include <string.h>

#define BASE_YEAR   2026
#define BASE_MONTH  3
#define BASE_DAY    1
#define BASE_HOUR   8
#define BASE_MIN    0
#define BASE_SEC    0
#define MAX_DAY_2026_MAR 20

typedef struct {
  float flow_duration;
  float Header_Length;
  float Protocol_Type;
  float Duration;
  float Rate;
  float Srate;
  float Drate;
  float fin_flag_number;
  float syn_flag_number;
  float rst_flag_number;
  float psh_flag_number;
  float ack_flag_number;
  float ece_flag_number;
  float cwr_flag_number;
  float ack_count;
  float syn_count;
  float fin_count;
  float urg_count;
  float rst_count;
  float HTTP;
  float HTTPS;
  float DNS;
  float Telnet;
  float SMTP;
  float SSH;
  float IRC;
  float TCP;
  float UDP;
  float DHCP;
  float ARP;
  float ICMP;
  float IPv;
  float LLC;
  float Tot_sum;
  float Min;
  float Max;
  float AVG;
  float Std;
  float Tot_size;
  float IAT;
  float Number;
  float Magnitue;
  float Radius;
  float Covariance;
  float Variance;
  float Weight;
  const char *label;
} FlowFeatures;

static inline const char *node_ip(int id) {
  switch(id) {
    case 1:  return "10.10.1.1";
    case 2:  return "10.10.1.12";
    case 3:  return "10.10.1.13";
    case 4:  return "10.10.1.14";
    case 5:  return "10.10.1.15";
    case 6:  return "10.10.1.16";
    case 7:  return "10.10.1.17";
    case 10: return "198.51.100.21";
    case 11: return "203.0.113.44";
    case 12: return "192.0.2.18";
    case 13: return "198.51.100.89";
    default: return "10.10.1.250";
  }
}

static inline const char *server_ip(void) {
  return "10.10.1.1";
}

static inline const char *extract_src_ip_from_payload(const char *payload) {
  static int parsed_node;

  if(payload != NULL && strstr(payload, "node=") != NULL) {
    parsed_node = 0;
    if(sscanf(payload, "%*[^n]node=%d", &parsed_node) == 1) {
      return node_ip(parsed_node);
    }
  }
  return "10.10.1.250";
}

static inline void build_timestamp(char *buf, size_t len) {
  unsigned long ts = clock_seconds();
  unsigned long total = BASE_HOUR * 3600UL + BASE_MIN * 60UL + BASE_SEC + ts;
  unsigned long days = total / 86400UL;
  unsigned long rem = total % 86400UL;
  unsigned long hh = rem / 3600UL;
  unsigned long mm = (rem % 3600UL) / 60UL;
  unsigned long ss = rem % 60UL;
  unsigned long day = BASE_DAY + days;

  if(day > MAX_DAY_2026_MAR) {
    day = MAX_DAY_2026_MAR;
    hh = 23;
    mm = 59;
    ss = 59;
  }

  snprintf(buf, len, "%04d-%02d-%02luT%02lu:%02lu:%02luZ",
           BASE_YEAR, BASE_MONTH, day, hh, mm, ss);
}

static inline float jrand(float base, float spread) {
  int r = (int)(random_rand() % 1000);
  float f = ((float)r / 1000.0f) - 0.5f;
  return base + (f * spread);
}

static inline void flow_zero(FlowFeatures *f) {
  memset(f, 0, sizeof(*f));
  f->label = "Benign";
}

static inline void profile_coap_sensor(FlowFeatures *f) {
  flow_zero(f);
  f->flow_duration = jrand(0.9f, 0.3f);
  f->Header_Length = 8;
  f->Protocol_Type = 17;
  f->Duration = f->flow_duration;
  f->Rate = jrand(1.1f, 0.3f);
  f->Srate = jrand(1.0f, 0.2f);
  f->Drate = jrand(1.0f, 0.2f);
  f->UDP = 1;
  f->IPv = 1;
  f->LLC = 1;
  f->Tot_sum = jrand(200, 40);
  f->Min = jrand(55, 10);
  f->Max = jrand(75, 10);
  f->AVG = jrand(65, 8);
  f->Std = jrand(5, 2);
  f->Tot_size = f->Tot_sum;
  f->IAT = jrand(1.0f, 0.4f);
  f->Number = jrand(3, 1);
  f->Magnitue = jrand(140, 20);
  f->Radius = jrand(10, 4);
  f->Covariance = jrand(0.2f, 0.1f);
  f->Variance = jrand(0.05f, 0.03f);
  f->Weight = 1;
  f->label = "Benign";
}

static inline void profile_motion_burst(FlowFeatures *f) {
  flow_zero(f);
  f->flow_duration = jrand(0.6f, 0.2f);
  f->Header_Length = 8;
  f->Protocol_Type = 17;
  f->Duration = f->flow_duration;
  f->Rate = jrand(4.0f, 1.0f);
  f->Srate = jrand(3.8f, 1.0f);
  f->Drate = jrand(3.7f, 1.0f);
  f->UDP = 1;
  f->IPv = 1;
  f->LLC = 1;
  f->Tot_sum = jrand(340, 50);
  f->Min = jrand(60, 8);
  f->Max = jrand(95, 10);
  f->AVG = jrand(80, 10);
  f->Std = jrand(10, 3);
  f->Tot_size = f->Tot_sum;
  f->IAT = jrand(0.25f, 0.1f);
  f->Number = jrand(5, 2);
  f->Magnitue = jrand(200, 25);
  f->Radius = jrand(18, 5);
  f->Covariance = jrand(0.6f, 0.2f);
  f->Variance = jrand(0.1f, 0.05f);
  f->Weight = 1;
  f->label = "Benign";
}

static inline void profile_mqtt_plug(FlowFeatures *f) {
  flow_zero(f);
  f->flow_duration = jrand(2.2f, 0.5f);
  f->Header_Length = 20;
  f->Protocol_Type = 6;
  f->Duration = f->flow_duration;
  f->Rate = jrand(1.4f, 0.3f);
  f->Srate = jrand(1.2f, 0.3f);
  f->Drate = jrand(1.1f, 0.3f);
  f->syn_flag_number = 1;
  f->psh_flag_number = 1;
  f->ack_flag_number = 3;
  f->ack_count = 3;
  f->syn_count = 1;
  f->TCP = 1;
  f->IPv = 1;
  f->LLC = 1;
  f->Tot_sum = jrand(450, 60);
  f->Min = jrand(80, 10);
  f->Max = jrand(120, 10);
  f->AVG = jrand(100, 12);
  f->Std = jrand(15, 4);
  f->Tot_size = f->Tot_sum;
  f->IAT = jrand(1.5f, 0.4f);
  f->Number = jrand(4, 1);
  f->Magnitue = jrand(220, 30);
  f->Radius = jrand(20, 5);
  f->Covariance = jrand(0.7f, 0.2f);
  f->Variance = jrand(0.15f, 0.05f);
  f->Weight = 1;
  f->label = "Benign";
}

static inline void profile_flood(FlowFeatures *f) {
  flow_zero(f);
  f->flow_duration = jrand(10.0f, 1.0f);
  f->Header_Length = 20;
  f->Protocol_Type = 6;
  f->Duration = f->flow_duration;
  f->Rate = jrand(950.0f, 80.0f);
  f->Srate = jrand(940.0f, 80.0f);
  f->Drate = jrand(10.0f, 3.0f);
  f->syn_flag_number = jrand(500, 60);
  f->syn_count = f->syn_flag_number;
  f->HTTP = 1;
  f->TCP = 1;
  f->IPv = 1;
  f->LLC = 1;
  f->Tot_sum = jrand(900000, 100000);
  f->Min = jrand(60, 4);
  f->Max = jrand(70, 4);
  f->AVG = jrand(65, 3);
  f->Std = jrand(3, 1);
  f->Tot_size = f->Tot_sum;
  f->IAT = jrand(0.001f, 0.001f);
  f->Number = jrand(15000, 1000);
  f->Magnitue = jrand(10000, 800);
  f->Radius = jrand(800, 80);
  f->Covariance = jrand(20, 4);
  f->Variance = jrand(400, 80);
  f->Weight = jrand(10, 2);
  f->label = "DoS";
}

static inline void profile_scan(FlowFeatures *f) {
  flow_zero(f);
  f->flow_duration = jrand(5.0f, 1.0f);
  f->Header_Length = 20;
  f->Protocol_Type = 6;
  f->Duration = f->flow_duration;
  f->Rate = jrand(80.0f, 15.0f);
  f->Srate = jrand(80.0f, 15.0f);
  f->Drate = jrand(1.0f, 0.5f);
  f->syn_flag_number = jrand(80, 15);
  f->rst_flag_number = jrand(10, 4);
  f->ack_flag_number = jrand(5, 2);
  f->ack_count = f->ack_flag_number;
  f->syn_count = f->syn_flag_number;
  f->rst_count = f->rst_flag_number;
  f->HTTP = 1;
  f->TCP = 1;
  f->IPv = 1;
  f->LLC = 1;
  f->Tot_sum = jrand(5000, 700);
  f->Min = jrand(60, 5);
  f->Max = jrand(80, 5);
  f->AVG = jrand(65, 5);
  f->Std = jrand(6, 2);
  f->Tot_size = f->Tot_sum;
  f->IAT = jrand(0.06f, 0.03f);
  f->Number = jrand(80, 15);
  f->Magnitue = jrand(300, 50);
  f->Radius = jrand(40, 8);
  f->Covariance = jrand(2, 1);
  f->Variance = jrand(4, 2);
  f->Weight = jrand(2, 1);
  f->label = "Scan";
}

static inline void profile_replay(FlowFeatures *f) {
  flow_zero(f);
  f->flow_duration = jrand(3.0f, 0.5f);
  f->Header_Length = 8;
  f->Protocol_Type = 17;
  f->Duration = f->flow_duration;
  f->Rate = jrand(5.0f, 1.0f);
  f->Srate = jrand(5.0f, 1.0f);
  f->Drate = jrand(5.0f, 1.0f);
  f->UDP = 1;
  f->IPv = 1;
  f->LLC = 1;
  f->Tot_sum = jrand(900, 80);
  f->Min = jrand(70, 2);
  f->Max = jrand(70, 2);
  f->AVG = jrand(70, 2);
  f->Std = jrand(0.5f, 0.5f);
  f->Tot_size = f->Tot_sum;
  f->IAT = jrand(0.2f, 0.05f);
  f->Number = jrand(12, 2);
  f->Magnitue = jrand(150, 20);
  f->Radius = jrand(10, 2);
  f->Covariance = jrand(0.1f, 0.05f);
  f->Variance = jrand(0.01f, 0.01f);
  f->Weight = 1;
  f->label = "Replay";
}

static inline void profile_malformed(FlowFeatures *f) {
  flow_zero(f);
  f->flow_duration = jrand(2.5f, 0.5f);
  f->Header_Length = 8;
  f->Protocol_Type = 17;
  f->Duration = f->flow_duration;
  f->Rate = jrand(6.0f, 1.0f);
  f->Srate = jrand(6.0f, 1.0f);
  f->Drate = jrand(1.0f, 0.5f);
  f->UDP = 1;
  f->IPv = 1;
  f->LLC = 1;
  f->Tot_sum = jrand(650, 80);
  f->Min = jrand(45, 8);
  f->Max = jrand(90, 10);
  f->AVG = jrand(54, 10);
  f->Std = jrand(18, 4);
  f->Tot_size = f->Tot_sum;
  f->IAT = jrand(0.3f, 0.1f);
  f->Number = jrand(12, 3);
  f->Magnitue = jrand(180, 20);
  f->Radius = jrand(16, 4);
  f->Covariance = jrand(1.2f, 0.3f);
  f->Variance = jrand(2.4f, 0.6f);
  f->Weight = jrand(2, 1);
  f->label = "Malformed";
}

static inline void print_features(const FlowFeatures *f) {
  printf(
    "flow_duration=%.2f Header_Length=%.2f Protocol_Type=%.2f Duration=%.2f Rate=%.2f Srate=%.2f Drate=%.2f "
    "fin_flag_number=%.2f syn_flag_number=%.2f rst_flag_number=%.2f psh_flag_number=%.2f ack_flag_number=%.2f "
    "ece_flag_number=%.2f cwr_flag_number=%.2f ack_count=%.2f syn_count=%.2f fin_count=%.2f urg_count=%.2f rst_count=%.2f "
    "HTTP=%.2f HTTPS=%.2f DNS=%.2f Telnet=%.2f SMTP=%.2f SSH=%.2f IRC=%.2f TCP=%.2f UDP=%.2f DHCP=%.2f ARP=%.2f ICMP=%.2f IPv=%.2f LLC=%.2f "
    "Tot_sum=%.2f Min=%.2f Max=%.2f AVG=%.2f Std=%.2f Tot_size=%.2f IAT=%.2f Number=%.2f Magnitue=%.2f Radius=%.2f Covariance=%.2f Variance=%.2f Weight=%.2f label=%s",
    f->flow_duration, f->Header_Length, f->Protocol_Type, f->Duration, f->Rate, f->Srate, f->Drate,
    f->fin_flag_number, f->syn_flag_number, f->rst_flag_number, f->psh_flag_number, f->ack_flag_number,
    f->ece_flag_number, f->cwr_flag_number, f->ack_count, f->syn_count, f->fin_count, f->urg_count, f->rst_count,
    f->HTTP, f->HTTPS, f->DNS, f->Telnet, f->SMTP, f->SSH, f->IRC, f->TCP, f->UDP, f->DHCP, f->ARP, f->ICMP, f->IPv, f->LLC,
    f->Tot_sum, f->Min, f->Max, f->AVG, f->Std, f->Tot_size, f->IAT, f->Number, f->Magnitue, f->Radius, f->Covariance, f->Variance, f->Weight, f->label
  );
}

#endif
