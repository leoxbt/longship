# longship with Docker

This page shows how to run the **Docker version** of longship on your own computer: start it, connect it to Bitcoin, back it up, restore it, update it and stop it.

You need no node box and no build tools. Docker starts two programs for you: longship, and a Tor of its own. The page opens only on the computer that runs it. You sign with your hardware wallet in the browser, as in every other version, and no seed or private key ever goes into longship.

**Before you use real bitcoin:** read [privacy model and honest limits](privacy.md), and practise once with test coins (a **Signet** vault). longship is under active development.

> The Docker version comes with release 0.2.0. If the [releases page](https://github.com/leoxbt/longship/releases) does not list a `compose.yaml` yet, the download in step 2 finds nothing.

**On this page:** [start](#start) · [the private link](#get-a-new-link) · [your own node](#connect-your-own-node) · [Linux](#linux-let-longship-reach-your-node) · [no node](#no-node-use-a-public-server-over-tor) · [sleep and restarts](#while-a-plan-sends) · [Automatic continue](#turn-on-automatic-continue) · [backup](#back-up-a-vault) · [restore](#restore-a-backup) · [update](#update) · [stop](#stop-and-start-again) · [what deletes your vaults](#which-commands-delete-your-vaults) · [port](#change-the-port) · [SSH tunnel](#use-it-from-another-computer) · [problems](#when-something-goes-wrong) · [what was tested](#what-was-tested)

## start

### 1. install Docker

- **Mac or Windows:** install [Docker Desktop](https://docs.docker.com/get-started/get-docker/) and open it. It has its own [licence terms](https://docs.docker.com/subscription/desktop-license/): free for personal use, paid for larger companies.
- **Linux:** install [Docker Engine](https://docs.docker.com/engine/install/) with its Compose plugin, version 28 or newer. In older versions, other computers on your network segment [can reach a port](https://docs.docker.com/engine/network/port-publishing/) that is meant for this computer only. They would still need your private link. If Docker answers "permission denied", put `sudo` in front of each `docker` command on this page.

Windows should work and has not been tested. Other programs that understand Docker's commands, such as Podman or OrbStack, were not tested either.

Open a terminal and check that Docker is ready:

```sh
docker compose version
```

It prints a version number.

### 2. download one file

```sh
mkdir longship
cd longship
curl -fLO https://github.com/leoxbt/longship/releases/latest/download/compose.yaml
```

You now have a folder `longship` with the file `compose.yaml` in it. You can also download the file with your browser, from the [releases page](https://github.com/leoxbt/longship/releases). Its name must stay `compose.yaml`.

The file names the exact longship and Tor programs by their digest, a kind of fingerprint. Docker refuses anything else.

**Type every `docker compose` command on this page in this folder.**

### 3. start longship

```sh
docker compose up -d
```

The first time, Docker downloads both programs. When the command ends, longship is running in the background. You can close the terminal.

### 4. open the page

```sh
docker compose exec longship longship link
```

It prints one line, your private link:

```text
http://127.0.0.1:8734/#token=…
```

Open it in a browser on the same computer. To connect a hardware wallet, use Chrome, Chromium, Brave or Edge. In other browsers you sign with PSBT files.

Keep the link to yourself: whoever uses this computer and has it can open the page. Your vaults still need their password.

### 5. create a vault

Give the vault a name and a strong password, and choose its network: **Signet** to practise, **Bitcoin mainnet** for real bitcoin. longship cannot recover a lost password.

The page then asks how to connect to Bitcoin. Nothing is chosen for you. The next sections explain the choices.

## get a new link

Every restart of longship makes a new link, and the old one stops working. Print the new one:

```sh
docker compose exec longship longship link
```

## connect your own node

Your own node is the private choice: no public server learns which addresses are yours from longship's questions.

A new vault says **No server chosen yet**. longship contacts no server, and cannot read or send, until you save one here.

longship needs an **Electrum server**, such as electrs, Fulcrum or ElectrumX. Bitcoin Core alone is not enough.

### the node is on this computer

1. On Linux, first read [the next section](#linux-let-longship-reach-your-node).
2. In **Connect to Bitcoin**, press **Detect my node**. longship asks this computer only, and lists what answered. Press **Use for reads** beside your node.
3. If your node is not found, choose **Own node** and type its address under **Read server address**:

   ```text
   tcp://host.docker.internal:50001
   ```

4. Choose how to send, then press **Save & test**.

`host.docker.internal` is Docker's name for your computer. `127.0.0.1` and `localhost` do not work here, because inside Docker they mean something else. longship says so if you type them. Change `50001` if your node uses another port.

**How to send.** **Public Tor servers** is recommended with your own node: each send goes over Tor to a public server. If you send through **My own node**, transactions normally enter the network from your node's internet address.

### the node is somewhere else at home

Choose **Own node** and type its IP address, for example:

```text
tcp://192.168.1.50:50001
```

Names that end in `.local`, such as `umbrel.local`, may not work in the Docker version. Use the IP address.

### Mempool on this computer

**Detect my node** also looks for a Mempool, on the ports 3006 and 4080. **Use for links and dollar values** saves it for both. (Test coins have no dollar value, so with a test network the button says **Use for links**.) If it runs on another port, type two addresses, with your port in place of `3000`:

- for links, which your browser opens: `http://localhost:3000/`
- for dollar values, which longship asks: `http://host.docker.internal:3000/`

## Linux: let longship reach your node

On a Mac you can skip this section.

On Linux, a node or a Mempool that listens only on `127.0.0.1` **cannot be reached** from the Docker version. It must also listen on the address that Docker gives your computer. Find that address:

```sh
ip addr show docker0
```

Look for the number after `inet`. It is often `172.17.0.1`, but not always.

- **A node:** in its settings, let it listen on that address too, on the same port. Then restart the node.
- **A Mempool that runs in Docker:** look in its own compose file for a `ports:` line that begins with `127.0.0.1:`. Add a second line with the `docker0` address, and keep the first, which your browser needs:

  ```yaml
  ports:
    - "127.0.0.1:4080:8080"
    - "172.17.0.1:4080:8080"
  ```

**Listening on `0.0.0.0` works too, but opens more than you need.** It means every address of the computer. Everyone on your home network can then reach the node or Mempool, and so can the internet if the computer has a public address and no firewall. Prefer the `docker0` address.

A firewall on the computer can still block the connection. That was not tested.

## no node: use a public server over Tor

Choose **Tor server**, pick one with **Choose a Tor server**, choose how to send, and press **Save & test**. Tor needs up to a few minutes after the first start.

**Tor hides your internet address from that server. It does not hide your wallet from it.** The server learns:

- every old address, and the new addresses that longship checks while it makes the plan
- which transactions you follow, and close to when each was sent
- so one operator can connect your old wallet to your new one

Sending through **Public Tor servers** does not change what the server you read from learns. Use your own node if you can. [The privacy page](privacy.md#network-layer-who-sees-what) says more.

## while a plan sends

**Keep the computer on and awake.** While it is off or asleep, nothing is sent. Set its energy settings so that it does not sleep, and leave a laptop open and plugged in. You can close the browser, and you can **Lock** the vault: the plan goes on.

**After sleep**, the plan goes on by itself. What came due meanwhile goes out later, with the gaps between sends kept, not all at once.

**After a restart** of longship or of the computer, longship and Tor start again by themselves once Docker runs, unless you had stopped them. On a Mac or Windows, turn on **Start Docker Desktop when you sign in** in Docker Desktop's settings, under **General**.

What the plan does after a restart depends on one setting:

| Automatic continue | After a restart |
| --- | --- |
| **Off** (as downloaded) | **Nothing is sent until you open the vault again.** Get a new link, open it, and type the vault's password |
| **On** | The vault opens by itself, locked, and the plan goes on without you |

## turn on Automatic continue

**The risk first.** While a plan sends, the vault's key is then saved beside the vault. Whoever takes your computer or its disk can open that vault: they see both wallets and the plan, and can send the signed transactions that still wait, all at once. They cannot move your coins anywhere else. The key is removed when the plan finishes or is paused, but a disk can keep traces of removed files.

Leave it off unless the computer runs without you for days.

1. Open `compose.yaml` in a text editor and find this line:

   ```yaml
         # - --keep-sending-after-restart
   ```

2. Remove the `# `, so that the line looks like this, in line with the ones above it:

   ```yaml
         - --keep-sending-after-restart
   ```

3. Let Docker use the changed file. This restarts longship:

   ```sh
   docker compose up -d
   ```

4. [Get a new link](#get-a-new-link) and open the vault once with its password.

To turn it off, put the `# ` back and do steps 3 and 4 again. longship removes the saved key when it starts.

## back up a vault

1. Open the vault.
2. Go to **settings**, find **This vault**, and press **Download backup**.

You get one `.zip` file. It is still encrypted and opens only with the vault's password. The key saved for Automatic continue is never in it. You can take a backup while the plan sends.

- Take a new backup after you sign. An older one does not have your signed transactions.
- Keep it on another disk, such as a USB stick.
- **Keep the original `.zip`, as it was downloaded.** If it was unpacked, you can [pack the folder again](#safari-unpacks-the-file-by-itself).
- The file's name shows the vault's name, the network and the time.

### Safari unpacks the file by itself

Unless you turned that off, Safari unpacks a downloaded `.zip`, and you find a folder instead. The best is to get the original file. Do one of these:

- Look in the **Trash**: Safari usually puts the `.zip` there. Drag it out.
- In Safari, open **Settings**, then **General**, and untick **Open "safe" files after downloading**. Then download the backup again.
- Download the backup again with another browser.

If you have only the folder, pack it again and restore that file. On a Mac, click the folder with the right mouse button and choose **Compress**. The folder must hold only the vault's two files, the one that ends in `.db` and the one that ends in `.db.salt`, with their names unchanged. Do not set a password on the `.zip`.

## restore a backup

This puts a backup back as a vault, for example on a new computer. longship may be running or not.

> **Never run two copies of the same vault.** Each would send on a schedule of its own. Before you open the restored vault, make sure that longship on the old computer is stopped and stays stopped.

1. On a new computer, do steps 1 and 2 of [start](#start) first.
2. Copy the backup into the folder of `compose.yaml`.
3. **On Linux only:** let longship read the file, with your file's name in place of `BACKUP.zip`. Without this, a backup that only you can read is refused, unless your user id happens to be 1000.

   ```sh
   chmod a+r BACKUP.zip
   ```

4. Restore it, again with your file's name in place of `BACKUP.zip`. Keep the `./` in front of it:

   ```sh
   docker compose run --rm --no-deps -v "./BACKUP.zip:/backup.zip:ro" longship restore /backup.zip
   ```

It answers `Restored the vault`, with the vault's name. If longship was not running, start it now with `docker compose up -d`. [Get a link](#get-a-new-link), choose the vault and type its password. The restore does not ask for the password.

A restore never replaces a vault. If one with the same name is there, it says so and changes nothing.

## update

longship never looks for new versions and never updates itself. You have a new version only when you download a new file.

1. **[Back up](#back-up-a-vault) every vault first.** A new version may change a vault so that the older version refuses to open it.
2. If you changed `compose.yaml` (the port, Automatic continue), remember what you changed: the new file does not have it.
3. In the folder of `compose.yaml`, keep the old file under another name and download the new one:

   ```sh
   mv compose.yaml compose-old.yaml
   curl -fLO https://github.com/leoxbt/longship/releases/latest/download/compose.yaml
   ```

4. Make your changes again in the new file.
5. Start the new version:

   ```sh
   docker compose up -d
   ```

6. [Get a new link](#get-a-new-link). Your vaults are still there. If a plan was sending and Automatic continue is off, open its vault now, or nothing more is sent.

## stop and start again

```sh
docker compose stop
```

longship and Tor stop within seconds, and stay stopped after a reboot too. A plan sends nothing while longship is stopped. Your vaults stay.

Start again:

```sh
docker compose up -d
```

Then [get a new link](#get-a-new-link).

## which commands delete your vaults

Your vaults are not in the folder of `compose.yaml`. Docker keeps them in a place of its own, a volume named `longship_vaults`.

**These keep your vaults:**

| What you do | What happens |
| --- | --- |
| `docker compose stop` | stops longship and Tor |
| `docker compose restart` | restarts them |
| `docker compose up -d` | starts them, or uses a changed file |
| `docker compose down` | stops them and removes the programs, not the vaults |
| moving or deleting the folder with `compose.yaml` | nothing: with the file in another folder, the vaults are there again |

**These delete ALL your vaults. There is no undo:**

| What you do | What happens |
| --- | --- |
| `docker compose down -v` | removes everything, the vaults too. The `-v` does it |
| `docker volume rm longship_vaults` | removes the vaults, if longship was removed with `down` before |
| `docker volume prune -a` | removes every volume that no program uses, from other programs too. After `docker compose down`, your vaults are among them |
| **Clean / Purge data**, **Reset to factory defaults** or uninstalling, in Docker Desktop | removes everything Docker keeps |

Be careful with every Docker command that has `prune` in it. What it removes differs between Docker versions.

Do not change the line `name: longship` in `compose.yaml` either. Docker finds your vaults by that name. With another name the list of vaults is empty, until you change it back.

### remove longship for good

When a migration is complete and checked, first erase the vault: press **Erase…** beside it in the vault list. That overwrites the vault's files before it deletes them. Then remove everything else. **This deletes all vaults:**

```sh
docker compose down -v
```

Downloaded backups are not touched. Delete them yourself.

## change the port

Does another program use port 8734? Open `compose.yaml`, find this line and change the number:

```yaml
x-port: &port "8734"
```

Then:

```sh
docker compose up -d
```

[Get a new link](#get-a-new-link). It has the new port. Change nothing under `ports:`. The `127.0.0.1` there keeps everyone else on your network out.

## use it from another computer

longship can run on a computer at home that is always on, while you open the page on your laptop. Do not open the port to your network for this. Use an SSH tunnel, an encrypted connection between the two. The computer at home must already accept SSH logins.

In these commands, put your own login in place of `you@your-server`.

1. On the laptop, open the tunnel:

   ```sh
   ssh -N -L 8734:127.0.0.1:8734 you@your-server
   ```

   It prints nothing. Leave this window open for as long as you use the page.

2. In a second window, log in and print the link:

   ```sh
   ssh you@your-server
   cd longship
   docker compose exec longship longship link
   ```

3. Open the link in the browser on the laptop. The hardware wallet goes into the laptop too.

Ctrl+C in the first window closes the tunnel. The plan goes on without it.

- **Port 8734 is in use on the laptop?** Use another one there, such as 9000, and change `8734` to `9000` in the link before you open it:

  ```sh
  ssh -N -L 9000:127.0.0.1:8734 you@your-server
  ```

- **Links to a Mempool on the computer at home** start with `http://localhost:` and its port, which on the laptop means the laptop. To use them, send that port through the tunnel too, for example 3006:

  ```sh
  ssh -N -L 8734:127.0.0.1:8734 -L 3006:127.0.0.1:3006 you@your-server
  ```

- **Backups are saved on the laptop.** To restore one, first copy it to the other computer:

  ```sh
  scp BACKUP.zip you@your-server:longship/
  ```

## when something goes wrong

See whether both programs run, and what longship and Tor report. The link is never in these reports.

```sh
docker compose ps
docker compose logs longship
docker compose logs tor
```

Docker may add advice of its own below an error, such as a `docker ai` command. You do not need it.

| What you see | What to do |
| --- | --- |
| `no link: longship does not answer on port …` | It has just started. Wait a few seconds and try again |
| `service "longship" is not running` | Start it: `docker compose up -d` |
| `no configuration file provided` | You are in another folder. Go to the one with `compose.yaml` |
| `port is already allocated` or `address already in use` | [Change the port](#change-the-port) |
| The page asks for a token, or your link stopped working | longship was restarted. [Get a new link](#get-a-new-link) |
| Tor is not ready | Wait a few minutes after a start. Then look at `docker compose logs tor`: it says `Bootstrapped 100%` when Tor is ready |
| `No server chosen yet` | Nothing is wrong: this vault has no server. [Connect your own node](#connect-your-own-node), or [use a public server over Tor](#no-node-use-a-public-server-over-tor) |
| The node on this computer is not found | On Linux, read [let longship reach your node](#linux-let-longship-reach-your-node). Is the Electrum server running, and on which port? |
| The vault list is empty | Is the line `name: longship` in `compose.yaml` as it was? |
| Restore: `is a folder, not a file` | The file's name was wrong. Docker then made an empty folder with that name. Remove the folder and use the right name |
| Restore: `longship may not read` | On Linux: `chmod a+r BACKUP.zip` |
| Restore: `This is not a longship backup` or `This .zip file has a password of its own` | Use the original `.zip`, as it was downloaded, or [pack the folder again](#safari-unpacks-the-file-by-itself) with only the vault's two files in it |
| Restore: `is already here` | There is a vault with that name. Nothing was changed |

## what was tested

Every command on this page was run on one Mac (Apple chip, Docker 29.10.2, Compose 5.8.1) before the release. The images were built on that Mac, because the released ones did not exist yet. So the download itself, and starting from the released file, were not tested.

- **Linux:** tried with Docker Engine 29.10.2 running inside Docker on the same Mac, not on a separate Linux computer. That covers the `docker0` advice, `chmod a+r`, the restart of the computer and the SSH tunnel. No firewall, no Intel or AMD processor.
- **Nodes and Mempool:** found and reached with small stand-ins, not with a real Electrum server or a real Mempool.
- **Not tested:** the second port in the SSH tunnel, for a Mempool, Docker versions older than 29, Windows, Safari, a hardware wallet in the Docker version, a computer that really sleeps, a real reboot of a Mac, and the buttons in Docker Desktop that delete data (what they do is from Docker's own documentation).
