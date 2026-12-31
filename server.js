
 // OPTIMIZED SEAT AVAILABILITY

const seatRequests = new Map();
const SEAT_TIMEOUT_MS = 10000;

function getSectionSeats(level, section, seatRefs) {
  const key = `${level}:${section}`;

  if (seatRequests.has(key)) {
    return seatRequests.get(key);
  }

  const request = db.getAll(
    ...seatRefs,
    {
      fieldMask: ["status", "expiresAt"]
    }
  ).finally(() => {
    seatRequests.delete(key);
  });

  seatRequests.set(key, request);

  return request;
}

app.get(
  "/api/seats/:level/:section",
  seatLimit,
  async (req, res) => {
    const startedAt = Date.now();
    let timeout;

    res.set("Cache-Control", "no-store");

    try {
      const level = Number(req.params.level);
      const section = Number(req.params.section);
      const levelInfo = LEVEL_SECTIONS[level];

      if (
        !levelInfo ||
        !Number.isInteger(section) ||
        section < levelInfo.first ||
        section > levelInfo.last
      ) {
        return res.status(400).json({
          status: false,
          message: "Invalid level or section."
        });
      }

      const seatRefs = Array.from(
        { length: SEATS_PER_SECTION },
        (_, index) => {
          const number = index + 1;
          const id = `L${level}-S${section}-N${String(number).padStart(2, "0")}`;

          return seatDocument(id);
        }
      );

      const deadline = new Promise((_, reject) => {
        timeout = setTimeout(() => {
          const error = new Error("SEAT_TIMEOUT");
          reject(error);
        }, SEAT_TIMEOUT_MS);
      });

      const snapshots = await Promise.race([
        getSectionSeats(level, section, seatRefs),
        deadline
      ]);

      const seatMap = new Map(
        snapshots.map(snap => [snap.id, snap])
      );

      const now = Date.now();

      const seats = seatRefs.map((ref, index) => {
        const snap = seatMap.get(ref.id);

        if (!snap) {
          throw new Error("Incomplete seat data.");
        }

        let status = "available";

        if (snap.exists) {
          const data = snap.data();

          if (data.status === "paid") {
            status = "sold";
          } else if (
            data.status === "pending" &&
            data.expiresAt &&
            data.expiresAt.toMillis() > now
          ) {
            status = "reserved";
          }
        }

        return {
          number: index + 1,
          id: ref.id,
          status
        };
      });

      console.log(
        `SEATS LOADED: Level ${level}, Section ${section}, ${Date.now() - startedAt}ms`
      );

      return res.json({
        status: true,
        level,
        section,
        seats
      });

    } catch (error) {
      console.error(
        "Seat loading error:",
        error.message
      );

      if (error.message === "SEAT_TIMEOUT") {
        res.set("Retry-After", "2");

        return res.status(503).json({
          status: false,
          message: "Seat loading is taking longer than expected. Please try again."
        });
      }

      return res.status(500).json({
        status: false,
        message: "Unable to retrieve seats. Please try again."
      });

    } finally {
      clearTimeout(timeout);
    }
  }
);
