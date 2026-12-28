# Lock the display card's firmware, or write it back

> **Status: NOT EXECUTED.** Written 2026-12-28, parked at the repository root
> until its EVIDENCE blocks are filled, then filed as `docs/runbooks/NN-…`.
> **Every command below is Candidate.** The image was made and checked on Dom0
> (`docs/runbooks/19-gpu-passthrough.md` §2 and §7); nothing has been read or
> written with a programmer yet, and the chip on this card has not been looked at.
> The locking commands ran on 2026-12-28 against the chip that flashrom 1.4.0
> simulates (`-p dummy`), a larger Winbond, and not against a real one.

For the GeForce GTX 970 of Dom0, in this order:

1. **First option: a chip that cannot be rewritten** (L1 to L6). Once, while the
   card is healthy. After it, no sample can change the card's firmware.
2. **Second option: write the original back** (§1 to §9), after `sandboxd` or
   `scripts/gpu-firmware.py` said `CHANGED`.

---

## First option: a chip that cannot be rewritten

A new chip of the same type gets the kept image and a lock, on the desk. Then it
is soldered in place of the old one, with **leg 3 lifted and joined to leg 4**.
The old chip is not written to: it is the way back.

**Why it holds.** Leg 3 is WP and leg 4 is ground. With its protection on and
leg 3 at ground, the chip refuses every write, and refuses to take the
protection off, whatever software asks
([datasheet](https://www.mouser.com/datasheet/2/949/w25x20cl_revf_20150806-1489633.pdf),
8.1.6 and 8.1.7). It takes a soldering iron to undo.

**Why not the chip that is on the card.** To lock that one it has to be clipped,
and on the board of the JetStream a capacitor, C86, stands where the jaw of the
clip would go: the clip is 6.6 mm wide and the chip 4.9 (estimated from the
photo in L1). Where there is room: clip it (§4), do §5 and §6, then L3 from
`--wp-enable` on, lift and join leg 3 in place as in L5, clip it again and do L4.

### L1. The card and its chip

| | |
|---|---|
| Maker, BIOS | Palit, 84.04.31.00.07, part `N10669`: [a JetStream's](https://www.techpowerup.com/vgabios/207407/207407) |
| Outputs | DVI-I, HDMI and three DisplayPort in the firmware's table, three mini-DisplayPort on the card: [the JetStream has them](https://www.techpowerup.com/gpu-specs/palit-gtx-970-jetstream.b3051) |
| Exact model | **Palit GeForce GTX 970 JetStream**, `NE5X970H14G2J` by the operator's record of the purchase. `NE5X970H14G2-2041J` is the same product: both are sold under EAN 4710636268540 ([short](https://www.komputronik.pl/product/244270/palit-geforce-gtx-970-4gb-jetstream.html), [long](https://www.quietpc.com/pal-ne5x970h14g2-2041j)) |

The model does not settle the chip: a maker changes it between batches, and the
photo below is of a reviewer's card from 2014.

On the JetStream's board
([photo](http://www.kitguru.net/wp-content/uploads/2014/09/DSCF33001.jpg), outputs
on the left) the chip is **U10**: on the front, under the cooler, between the
uppermost coil and the GPU, just above the crystal Y1. A white dot marks leg 1,
and legs 1 to 4 are the upper row, **from right to left**. The marking is hard to
read there and fits `winbond 25X20CL…`, `1411`. The other chip with eight legs,
above it to the right, is a regulator (`RT9059`).

Whoever takes the cooler off reads the marking of U10 first and looks it up in
§3. **1.8 V: stop.** Another 3.3 V make than Winbond: the new chip should do as
well, which nobody has tried on this card.

```
EVIDENCE L1   marking of U10, photo


```

### L2. What it needs

- Two Winbond **`W25X20CLSNIG`** (SOIC-8, 3.9 mm wide), one of them a spare. No
  longer made, still sold singly. Not a `25LD020`: later versions have a command
  that opens a protected sector again
  ([ISSI's datasheet](https://issi.com.cn/WW/pdf/25CD512-010-020.pdf), appendix 2).
- A socket adapter from SOIC-8 to DIP-8, the **150 mil** one.
- The Raspberry Pi and the image of §1, and eight female-female jumper wires.
- **flashrom 1.4 or later** (`flashrom --version`), which Raspberry Pi OS has
  since Debian 13. 1.3 cannot lock this chip.
- For L5: hot air, flux, a fine tip and a microscope, so a repair shop, unless you
  do this often. Thermal paste.

### L3. Write the new chip and lock it

Pi off. The chip in the socket, leg 1 at the socket's mark:

| Leg of the chip | | Pin of the Pi's header |
|---|---|---|
| 1, at the dot | CS | 24 |
| 2 | data out | 21 |
| 3 | WP | **20, ground** |
| 4 | ground | 25 |
| 5 | data in | 19 |
| 6 | clock | 23 |
| 7 | HOLD | 1, 3.3 V |
| 8 | 3.3 V | 17 |

Leg 3 is at ground from the start, as it will be on the card. The first write
works all the same: WP counts once the protection is on. Check the table again,
then switch the Pi on.

```bash
P=linux_spi:dev=/dev/spidev0.0,spispeed=1000
IMG=gpu-flash-2026-12-28-chip-order.bin
sha256sum $IMG                        # the line in §1
sudo flashrom -p $P                   # must name "W25X20" (256 kB, SPI)
sudo flashrom -p $P -w $IMG           # has to end in VERIFIED
sudo flashrom -p $P --wp-enable --wp-range=0x0,0x40000
sudo flashrom -p $P --wp-status
```

The last one has to say:

```
Protection range: start=0x00000000 length=0x00040000 (all)
Protection mode: hardware
```

### L4. Try to break the lock

Pi off for ten seconds, and on again: the lock has to survive that. **Both
commands with flashrom's `-w` and `--wp-disable` have to fail.** `test.bin` is the
image with another last byte, which nothing uses.

```bash
cp $IMG test.bin
printf '\377' | dd of=test.bin bs=1 seek=262143 conv=notrunc
sudo flashrom -p $P --wp-disable      # Failed to apply new WP settings
sudo flashrom -p $P -w test.bin       # Block protection could not be disabled! … Write Failed!
sudo flashrom -p $P -r after.bin
cmp after.bin $IMG && echo SAME
```

- **Both failed, and `SAME`: it is locked.**
- *One of them worked*: it is not. Look at the wire of leg 3, and do L3 again from
  the start, because `test.bin` may be in the chip.

To take the lock off again, for another image: leg 3 to 3.3 V instead of ground,
then `--wp-disable --wp-range=0x0,0x0`.

```
EVIDENCE L4


```

### L5. Solder it in

Take the card out as in §2. For whoever does it:

1. Cooler off. Photo of U10 with its dot, before anything is heated.
2. Shield the capacitor C86 beside it. Take U10 off with hot air, **keep it**, and
   mark it as the original.
3. On the new chip, bend **leg 3 up** until it cannot touch its pad.
4. Solder the other seven legs, leg 1 at the dot. The pad under leg 3 stays empty.
5. Join **leg 3 to leg 4**, the one beside it, with a short piece of thin wire.
   The metal tab about half a millimetre from leg 4 belongs to the regulator U12
   and is not ground: no solder there.
6. Measure, then cooler on with new thermal paste.

**Leg 3 must be lifted.** On a GTX 1080 it was
[wired straight to the supply](https://hardforum.com/threads/my-evga-1080-ftw-has-died-please-help.2015556/).
Joined to leg 4 while on such a pad, it shorts the card's 3.3 V.

With the multimeter, the card without power:

| Between | Has to be |
|---|---|
| leg 3 and leg 4 | below 1 Ω: this is the lock |
| leg 8 and leg 4 | not a short, and about what it was before the work |
| leg 3 and leg 2 | not a short |

```
EVIDENCE L5   the three measurements, photo


```

### L6. Back in the PC

As in §9. The contents are the ones from before, so the copies in `state/` stay
as they are and `check` has to find nothing.

- *No picture*: off at once, and the old chip back in.
- **Read the old chip in the socket**, wired as in L3 but with leg 3 at 3.3 V or
  free: §5 and §6. `SAME` proves the image against the chip itself. Then keep it
  with the card's papers.

`sandboxd` goes on comparing: that is how a joint that came loose would show. An
update of the card's firmware is no longer possible without undoing this.

```
EVIDENCE L6


```

---

## Second option: write the original back

A Raspberry Pi with a clip on the card's flash chip writes the kept image back,
with the card out of the PC.

**Why not from Dom0.** The rewritten card would take part in its own repair: it
can refuse the write or show a result that is not in the flash. Out of the PC
only the chip answers.

**First run: steps 1 to 6 only, while the card is healthy.** They write nothing.
They show that the clip works on this card and that the image is right, order
included, which are the two things this document assumes.

**What this does not repair.** If Dom0 has *booted* with the rewritten card,
the card's code ran before Xen. Treat Dom0 as compromised and install it again;
a clean card does not undo that.

---

## 1. What it needs

- A Raspberry Pi with the 40-pin header; the 4B is fine. Its pins are 3.3 V.
- A SOIC-8 test clip: Pomona 5250. **Look first whether there is room for it**
  (§4).
- Six female-female jumper wires, 10 cm.
- A multimeter. A phone camera or a magnifier for the chip's marking.
- A 1 kΩ resistor, only for a chip that refuses to be written (§7).
- Perhaps thermal paste: the chip can be under the cooler.

**Not a CH341A programmer** as it is sold: many put 5 V on the data lines of a
3.3 V chip ([libreboot](https://libreboot.org/docs/install/spi.html),
[thingino](https://blog.thingino.com/ch341a-programmer-voltage-bug-fix)).

The image, 262144 bytes, the whole chip in the chip's own order:

```
87f49c38285732540c91382c894e95ab41a26b73a88e6e9df137067c464f63a8  gpu-flash-2026-12-28-chip-order.bin
```

**Keep it, and that line, somewhere that is not Dom0.** A BIOS file from the web
or from `nvflash` is not a substitute: it lacks the header the chip starts with
and is smaller than the chip. Someone with a GTX 970 and only such a file
[did not get it back](https://www.computerbase.de/forum/threads/gtx970-mit-zerflashtem-bios-rettbar.1765960/page-3).
From a copy in `state/`:

```bash
python3 scripts/gpu-firmware.py chip-order state/0000-01-00.0.flash gpu-flash-chip-order.bin
```

On the Pi, once:

```bash
sudo raspi-config nonint do_spi 0     # SPI on
sudo apt install flashrom
ls /dev/spidev0.0                     # not there: reboot the Pi
sha256sum gpu-flash-2026-12-28-chip-order.bin
```

```
EVIDENCE 1


```

---

## 2. Take the card out

Shut Dom0 down. Switch the power supply off, pull the mains plug, press the
power button once to empty it. Touch bare metal of the case. Take off the
card's power cables and its screw, open the slot's latch, pull the card.

After an alarm: do not start the PC again with the card in it "to look".

---

## 3. Find the chip and read its marking

A black chip with **eight legs, four on each side**, about 5 x 4 mm, on either
side of the board. On cards of this model it is one of these, all 256 KiB and
all known to flashrom:

| Marking | Maker | Supply |
|---|---|---|
| `25LD020` | PMC / Chingis | 3.3 V |
| `25Q20B`, `25Q20C` | GigaDevice | 3.3 V |
| `25X20CL` | Winbond | 3.3 V |
| `25L2005`, `25L2006E` | Macronix | 3.3 V |

Look up the datasheet of the exact marking all the same. **Stop if it says
1.8 V** (`25Q20EW`, `25LQ20`, `25U20…`): the Pi's 3.3 V can destroy it.

**Two such chips?** Some cards have a second BIOS in a chip of its own, chosen by
a switch or by the output the monitor is on
([Gigabyte's GTX 970 G1](https://zanevaniperen.com/kb/0019-gtx970-bios-fix)).
**The two can differ, so the image must not be written to both.** It is of one of
them, the one in use on 2026-12-28. Read both (§5), and give the files names that
say which chip they are of. The one that is `SAME` in §6 is the image's chip, and
the only one it may be written to. Keep the other's file as its own backup. A
small switch on the card, or "Dual BIOS" on its box, says the same before the
cooler is off.

Take a photo, with the dot that marks pin 1.

```
EVIDENCE 3   marking, voltage, one chip or two


```

---

## 4. Wire it, with the Pi switched off

With the multimeter, on the chip: resistance between leg 8 (supply) and leg 4
(ground). **Below about 1 kΩ, do not use the clip**: the Pi would have to feed
the rest of the card as well. Go to §8.

| Leg of the chip | | Pin of the Pi's header |
|---|---|---|
| 1, at the dot | CS | 24 |
| 2 | data out | 21 |
| 3 | WP | not connected |
| 4 | ground | 25 |
| 5 | data in | 19 |
| 6 | clock | 23 |
| 7 | HOLD | not connected |
| 8 | 3.3 V | 17 |

The legs count anticlockwise from the dot, seen from above. **17 is 3.3 V; 2 and
4 on that header are 5 V.** WP and HOLD are normally held up by the board.

**Room for the clip**: 6.6 mm along the chip, and the jaws outside both rows of
legs. On the JetStream's board C86 is probably in the way at leg 5 (L1). Do not
press it against a part: §8.

Put the clip on the chip first, then the wires on the Pi, check the table once
more, then switch the Pi on. If it does not start or restarts, switch it off at
once: the card draws too much. §8.

---

## 5. Read the chip, twice

```bash
P=linux_spi:dev=/dev/spidev0.0,spispeed=1000
sudo flashrom -p $P                   # must name ONE chip of 256 kB
sudo flashrom -p $P -r read1.bin
sudo flashrom -p $P -r read2.bin
sha256sum read1.bin read2.bin
```

- *Several names for the chip*: add `-c "<the one that fits the marking>"` to
  every command.
- *No chip, or the two files differ*: the clip. Pi off, clean the legs, put it
  on again. Several tries are normal. Then `spispeed=500`.
- *Only `00` or `FF` in the file* (`xxd read1.bin | head`): no contact, or the
  card holds the lines. It is not what the chip contains. Do not write.

**Do not go on until both files are the same and are not empty.**

```
EVIDENCE 5


```

---

## 6. Compare

```bash
cmp read1.bin gpu-flash-2026-12-28-chip-order.bin && echo SAME
```

- **`SAME`: there is nothing to write back.** Go to §9. On the first run this is
  the result to expect, and it proves the image and its order.
- **Different, on the first run, with a healthy card: stop.** Then the image or
  its order is wrong, and writing it would break the card. Keep `read1.bin`: it is
  the better backup.
- **Different, after an alarm: that is what the sample wrote.** Keep `read1.bin`
  with the job's number, away from Dom0.

```
EVIDENCE 6


```

---

## 7. Write it back

Only after an alarm, and only if §6 said `SAME` on an earlier, healthy day. Do
not touch the clip meanwhile.

```bash
sudo flashrom -p $P -w gpu-flash-2026-12-28-chip-order.bin     # has to end in VERIFIED
sudo flashrom -p $P -r after.bin
cmp after.bin gpu-flash-2026-12-28-chip-order.bin && echo SAME
```

- *It fails or does not verify*: **leave everything connected** and run it again.
  The chip can be written as often as needed as long as it answers.
- *`Block protection could not be disabled!` or `Unsetting lock bit(s) failed.`*:
  the chip is write-protected and WP, leg 3, holds the protection. Without that,
  flashrom lifts a protection by itself before it writes. Pi off, leg 3 through
  **1 kΩ** to the Pi's pin 1 (3.3 V), Pi on, and measure from leg 3 to leg 4:
  - *2.5 V or more*: write again.
  - *less*: the board holds leg 3 down. Not a smaller resistor: §8.

  `--wp-status` does not help here. flashrom 1.3 (Debian 12) has it for none of
  the chips in §3, and 1.4 (Debian 13) only for the `25X20`. For the others it
  says `WP operations are not implemented for this chip`, which is not a fault of
  the chip.

```
EVIDENCE 7


```

---

## 8. When the clip does not work

The board loads the lines, or something is in the clip's way. Then the chip has
to come off the board (hot air), into a SOIC-8 socket or adapter on the same
wires, with 10 kΩ from legs 3 and 7 to leg 8 and 100 nF between legs 8 and 4. A
new chip of the same type, written first and soldered in place of the old one,
is as good and leaves the old one as evidence. Then make it a locked one: L2 to
L5. A repair shop for graphics cards does this every day: give them the image.

Another card of the same model is the other way out. The template knows the
card by its slot and model; its own firmware is then a new copy (runbook 19 §2).

---

## 9. Put it back

Pi off, clip off, card in, power cables, monitor on the output it was on. Start
Dom0, and before `sandboxd`:

```bash
cd /root/drakvuf-multios-sandbox
python3 scripts/gpu-firmware.py check 01:00.0
```

Then one harmless analysis with the card.

```
EVIDENCE 9


```

---

## When to do this

| | |
|---|---|
| Once, soon | the first option, L1 to L6 |
| Once, without the first option, and if the clip fits | §1 to §6, to prove the image and the clip |
| `CHANGED` | all of it, and do not start the PC with the card in it before |
| Dom0 crashed, hung or lost power **during** an analysis with the card, or the card did not come back from one | §2 to §6 before the next start. It was not compared |
| Before an ordinary reboot | not this: `scripts/gpu-firmware.py check` |

Opening the PC and clipping the chip wears both. Done at every reboot, it would
sooner break the card than find something.

Sources: flashrom on the [Raspberry Pi](https://flashrom.org/user_docs/raspberry_pi.html)
(the pins) and [in a circuit](https://flashrom.org/user_docs/in_system.html); chips
seen on GTX 970 boards: [ASUS](https://schemcad.com/s/board/laptops/ASUS/ASUS_GTX970_4GD5_REV1.01_60PA06W0-VG0A31.fz),
[ASUS Strix](https://schemcad.com/s/board/laptops/ASUS/ASUS_GEFORCE_GTX970_STRIX_OC_C2004PM_REV._1.00_60YV07F0-VG0A05.fz),
Gigabyte and the forum thread above; the clip's
[width](https://datasheet.sic-components.com/2074413g-en-2019_Pomona_Catalog_w.pdf);
the 1 kΩ limit is
[a rule of thumb](https://forums.tomshardware.com/threads/recovering-a-motherboard-graphics-card-from-a-bad-bios-flash-with-ch341-flasher-1-8v-adapter-and-a-soic-8-clip.3593910).
