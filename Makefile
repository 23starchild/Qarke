QARKE := ./qarke

.PHONY: doctor inspect inspect-tree inspect-modules inspect-interfaces inspect-protocol inspect-crypto \
	inspect-config inspect-deps inspect-tests inspect-git security security-crypto security-secrets \
	test test-unit test-integration test-protocol test-crypto test-negative test-boundary \
	test-regression attack attack-fuzz benchmark benchmark-baseline report report-all \
	preflight release-check sweep-full

doctor:
	$(QARKE) doctor
inspect:
	$(QARKE) inspect all
inspect-tree:
	$(QARKE) inspect tree
inspect-modules:
	$(QARKE) inspect modules
inspect-interfaces:
	$(QARKE) inspect interfaces
inspect-protocol:
	$(QARKE) protocol inspect
inspect-crypto:
	$(QARKE) crypto inspect
inspect-config:
	$(QARKE) inspect config
inspect-deps:
	$(QARKE) deps inventory
inspect-tests:
	$(QARKE) inspect tests
inspect-git:
	$(QARKE) inspect git
security:
	$(QARKE) audit all
security-crypto:
	$(QARKE) crypto inspect
security-secrets:
	$(QARKE) audit secrets
test:
	$(QARKE) test all
test-unit:
	$(QARKE) test unit
test-integration:
	$(QARKE) test integration
test-protocol:
	$(QARKE) protocol framing
test-crypto:
	$(QARKE) crypto vectors
test-negative:
	$(QARKE) test negative
test-boundary:
	$(QARKE) test boundary
test-regression:
	$(QARKE) test regression
attack:
	$(QARKE) hostile all --authorize-hostile
attack-fuzz:
	$(QARKE) fuzz all --authorize-hostile
benchmark:
	$(QARKE) bench all
benchmark-baseline:
	$(QARKE) bench baseline
report:
	$(QARKE) report all
report-all:
	$(QARKE) report all
preflight:
	$(QARKE) release check
release-check:
	$(QARKE) release check
sweep-full:
	$(QARKE) sweep full
