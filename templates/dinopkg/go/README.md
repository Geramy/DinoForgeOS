# dinoforge-go-app (Go `GOOS=dinoforge` + DinoPkg)

## Build for DinoForgeOS (`aarch64` or `x86_64`)

```bash
GOOS=dinoforge GOARCH=arm64 go build -o bin/dinoforge-go-app .
dinopkg check
dinopkg pack
```
