CONTIKI_PROJECT = server-node temp-sensor-node humidity-sensor-node motion-sensor-node smart-lock-node smart-light-node smart-plug-node attacker-flood-node attacker-scan-node attacker-replay-node attacker-invalid-node
all: $(CONTIKI_PROJECT)

MODULES += os/net/app-layer/coap

CONTIKI = ../../..
include $(CONTIKI)/Makefile.include
