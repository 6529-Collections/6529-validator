# Installer text from version 0.31.18

**The tests preserve older wording. Do not follow the wallet advice or run the commands.**

The interface tests compare the wallet warning and the order of the
three Mac service labels. The Mac commands stop services and delete
their startup files.

```text
With signing rules, remove it on Identity: Remove a
  wallet. Without them, the validator's page can't remove another wallet
  yet, so move the NFTs out of the stolen wallet.
```

```text
launchctl bootout gui/$(id -u)/io.6529.validator.app; rm -f ~/Library/LaunchAgents/io.6529.validator.app.plist
launchctl bootout gui/$(id -u)/io.6529.validator.updater; rm -f ~/Library/LaunchAgents/io.6529.validator.updater.plist
launchctl bootout gui/$(id -u)/io.6529.validator.agent; rm -f ~/Library/LaunchAgents/io.6529.validator.agent.plist
```

## Upgrade

The Mac service tests compare these four lines with the old upgrade
screen. They replace files and restart the service. Do not run them.

```text
tar -xzf "validator-$VERSION-$TARGET.tar.gz"
sudo cp -R "validator-$VERSION-$TARGET" /usr/local/6529-validator/
sudo ln -sfn "/usr/local/6529-validator/validator-$VERSION-$TARGET/validator" /usr/local/bin/validator
sudo launchctl kickstart -k system/io.6529.validator
```
