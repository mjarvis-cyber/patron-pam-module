SO_NAME ?= pam_patron.so
INSTALLER_NAME ?= pam-installer
PAM_SRC = ./src/linux/pam/pam_mod.c
INSTALLER_SRC = ./src/linux/installer/installer.c
OUT_REL = ./target/release
OUT_DBG = ./target/debug

PAM_OUT_DIR = linux/pam
INSTALLER_OUT_DIR = linux/installer

all: release debug

release: pam-release installer-release

debug: pam-debug installer-debug

pam-release:
	mkdir -p $(OUT_REL)/$(PAM_OUT_DIR)
	gcc -s -Os -fPIC -fno-stack-protector --shared $(PAM_SRC) -o $(OUT_REL)/$(PAM_OUT_DIR)/$(SO_NAME)

pam-debug:
	mkdir -p $(OUT_DBG)/$(PAM_OUT_DIR)
	gcc -DDEBUG -Og -g -gdwarf-2 -fPIC -fno-stack-protector --shared $(PAM_SRC) -o $(OUT_DBG)/$(PAM_OUT_DIR)/$(SO_NAME)

installer-release:
	mkdir -p $(OUT_REL)/$(INSTALLER_OUT_DIR)
	gcc -s -Os $(INSTALLER_SRC) -static -I ${PCH_INC_REL} -o $(OUT_REL)/$(INSTALLER_OUT_DIR)/$(INSTALLER_NAME)

installer-debug:
	mkdir -p $(OUT_DBG)/$(INSTALLER_OUT_DIR)
	gcc -DDEBUG -Og -g -gdwarf-2 $(INSTALLER_SRC) -static -I ${PCH_INC_DBG} -o $(OUT_DBG)/$(INSTALLER_OUT_DIR)/$(INSTALLER_NAME)

clean:
	rm -rf $(OUT_REL) $(OUT_DBG)
