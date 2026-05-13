.PHONY: install dev build clean

install:
	npm install

dev:
	sudo npm run tauri dev

build:
	npm run tauri build

clean:
	rm -rf node_modules
	rm -rf dist
	rm -rf src-tauri/target
	rm -f src-tauri/src/bpf/*.skel.rs
	rm -f src-tauri/src/bpf/*.bpf.o
