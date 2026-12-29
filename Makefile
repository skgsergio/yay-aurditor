CONFIG_HOME := $(or $(XDG_CONFIG_HOME),$(HOME)/.config)
YAY_DIR     := $(CONFIG_HOME)/yay
INIT        := $(YAY_DIR)/init.lua
HOOK        := require("yay-aurditor")

.PHONY: test install uninstall

test:
	@python3 -I -B tests/unit.py
	@tests/run.sh

install:
	install -Dm644 yay-aurditor.py "$(YAY_DIR)/yay-aurditor.py"
	install -Dm644 yay-aurditor.lua "$(YAY_DIR)/yay-aurditor.lua"
	@if grep -qxF '$(HOOK)' "$(INIT)" 2>/dev/null; then \
	  echo "hook already enabled in $(INIT)"; \
	else \
	  [ ! -s "$(INIT)" ] || [ -z "$$(tail -c1 "$(INIT)")" ] || echo >> "$(INIT)"; \
	  echo '$(HOOK)' >> "$(INIT)"; \
	  echo "hook enabled in $(INIT)"; \
	fi

# The require line goes first: yay cannot load init.lua if the module is missing.
uninstall:
	[ ! -f "$(INIT)" ] || sed -i --follow-symlinks '/^require("yay-aurditor")$$/d' "$(INIT)"
	rm -f "$(YAY_DIR)/yay-aurditor.lua" "$(YAY_DIR)/yay-aurditor.py"
