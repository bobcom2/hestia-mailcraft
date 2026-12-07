<?php
// Threat map of the SECURITY page (Overview and Status, administrators): included by
// list_crowdsec.php with $cs_map (v-list-crowdsec-map json) and crowdsec_world.php loaded.
?>
		<?php if (is_array($cs_map) && function_exists("cs_world_xy")) {
			// Threat map: each place attacks came from, an arc from it to this server
			$cs_kinds = [
				"ssh" => _("SSH"),
				"web" => _("Web"),
				"mail" => _("Mail"),
				"other" => _("Other"),
			];
			$cs_server = is_array($cs_map["SERVER"] ?? null) && is_numeric($cs_map["SERVER"]["LAT"] ?? null) && is_numeric($cs_map["SERVER"]["LON"] ?? null)
				? cs_world_xy((float) $cs_map["SERVER"]["LAT"], (float) $cs_map["SERVER"]["LON"])
				: null;
			$cs_points = [];
			$cs_kind_totals = array_fill_keys(array_keys($cs_kinds), 0);
			$cs_kind_totals_24h = $cs_kind_totals;
			$cs_count_7d = 0;
			$cs_count_24h = 0;
			$cs_countries_24h = [];
			foreach ((array) ($cs_map["POINTS"] ?? []) as $p) {
				if (!is_array($p) || !is_numeric($p["LAT"] ?? null) || !is_numeric($p["LON"] ?? null)) {
					continue;
				}
				$kinds = array_intersect_key(array_map("intval", (array) ($p["KINDS"] ?? [])), $cs_kinds);
				arsort($kinds);
				$kind = (string) (array_key_first($kinds) ?? "other");
				$n = (int) ($p["COUNT"] ?? 0);
				$n24 = (int) ($p["COUNT_24H"] ?? 0);
				foreach ($kinds as $k => $kn) {
					$cs_kind_totals[$k] += $kn;
				}
				// Last 24 hours by kind: the place's share (its alerts are of one kind almost always)
				$cs_kind_totals_24h[$kind] += $n24;
				$cs_count_7d += $n;
				$cs_count_24h += $n24;
				if ($n24 > 0) {
					$cs_countries_24h[cs_str($p["COUNTRY"] ?? "")] = true;
				}
				[$x, $y] = cs_world_xy((float) $p["LAT"], (float) $p["LON"]);
				$arc = "";
				if ($cs_server !== null) {
					[$sx, $sy] = $cs_server;
					$dist = hypot($sx - $x, $sy - $y);
					if ($dist > 4) {
						// A curve that rises toward the middle, higher for a longer way
						$cx = ($x + $sx) / 2;
						$cy = ($y + $sy) / 2 - $dist * 0.32;
						$arc = sprintf("M%.1f %.1fQ%.1f %.1f %.1f %.1f", $x, $y, $cx, $cy, $sx, $sy);
					}
				}
				$cs_tip = [
					"place" => cs_str($p["COUNTRY_NAME"] ?? "") ?: cs_str($p["COUNTRY"] ?? ""),
					"n" => $n,
					"n24" => $n24,
					"ips" => (int) ($p["IPS"] ?? 0),
					"banned" => (int) ($p["BANNED"] ?? 0),
					"as" => cs_str($p["AS"] ?? ""),
					"attack" => cs_alert_label(cs_str($p["SCENARIO"] ?? "")),
					"kind" => $cs_kinds[$kind],
					"last" => cs_alert_time($p["LAST"] ?? "")[0],
				];
				$cs_points[] = [
					"x" => $x,
					"y" => $y,
					"arc" => $arc,
					"kind" => $kind,
					"n" => $n,
					"n24" => $n24,
					"r" => round(min(7.5, 1.6 + sqrt($n) * 0.45), 1),
					"tip" => $cs_tip,
					// The same details in one line, for screen readers (the page's script keeps it in step with the period)
					"label" => implode(", ", array_filter([
						$cs_tip["place"],
						$cs_tip["kind"] . " · " . $cs_tip["attack"],
						str_replace(["%n", "%a"], [number_format($n), $cs_tip["ips"]], _("%n attacks from %a addresses"))
							. ($cs_tip["banned"] ? " · " . str_replace("%b", $cs_tip["banned"], _("%b banned now")) : ""),
						$cs_tip["as"],
						$cs_tip["last"] !== "" ? sprintf(_("Last %s"), $cs_tip["last"]) : "",
					], fn($part) => $part !== "")),
				];
			}
			// Small places on top, so that none hides under a big one
			usort($cs_points, fn($a, $b) => $b["n"] <=> $a["n"]);
			$cs_n_countries = count(array_filter((array) ($cs_map["COUNTRIES"] ?? []), "is_array"));
			$cs_n_places_24h = count(array_filter($cs_points, fn($cp) => $cp["n24"] > 0));
			$cs_map_title = sprintf(_("Attacks on this server in the last 7 days, from %d places in %d countries"), count($cs_points), $cs_n_countries);
			$cs_map_title_24h = sprintf(_("Attacks on this server in the last 24 hours, from %d places in %d countries"), $cs_n_places_24h, count($cs_countries_24h));
			$cs_unplaced = max(0, (int) ($cs_map["TOTAL"] ?? 0) - (int) ($cs_map["LOCATED"] ?? 0));
		?>
			<h2 class="u-mt20 u-mb10 u-pl30"><?= tohtml(_("Threat Map")) ?></h2>
			<div class="cs-block">
				<div class="cs-map js-cs-map" data-range="7d">
					<svg class="cs-map-svg" viewBox="0 0 <?= CS_WORLD_W ?> <?= CS_WORLD_H ?>" role="group" aria-labelledby="cs-map-title">
						<title id="cs-map-title" data-n="<?= tohtml($cs_map_title) ?>" data-n24="<?= tohtml($cs_map_title_24h) ?>"><?= tohtml($cs_map_title) ?></title>
						<defs>
							<pattern id="cs-map-grid" width="25" height="25" patternUnits="userSpaceOnUse">
								<path d="M25 0H0V25" fill="none" class="cs-map-gridline"/>
							</pattern>
							<radialGradient id="cs-map-glow">
								<stop offset="0" stop-color="#5ee7ff" stop-opacity="0.55"/>
								<stop offset="1" stop-color="#5ee7ff" stop-opacity="0"/>
							</radialGradient>
						</defs>
						<rect width="100%" height="100%" fill="url(#cs-map-grid)"/>
						<path class="cs-map-land" d="<?= CS_WORLD_LAND ?>"/>
						<g class="cs-map-trails" aria-hidden="true">
							<?php foreach ($cs_points as $i => $cp) { if ($cp["arc"] === "") { continue; } ?>
								<path class="cs-map-trail k-<?= $cp["kind"] ?><?= $cp["n24"] > 0 ? " is-24h" : "" ?>" d="<?= $cp["arc"] ?>"/>
							<?php } ?>
						</g>
						<g class="cs-map-fly" aria-hidden="true"></g>
						<?php if ($cs_server !== null) { ?>
							<g class="cs-map-server" aria-hidden="true" transform="translate(<?= $cs_server[0] ?> <?= $cs_server[1] ?>)">
								<circle r="16" fill="url(#cs-map-glow)"/>
								<circle class="cs-map-server-ring" r="5"/>
								<circle class="cs-map-server-dot" r="2.6"/>
							</g>
						<?php } ?>
						<g class="cs-map-dots">
							<?php foreach ($cs_points as $i => $cp) { ?>
								<circle class="cs-map-dot k-<?= $cp["kind"] ?><?= $cp["n24"] > 0 ? " is-24h" : "" ?>" cx="<?= $cp["x"] ?>" cy="<?= $cp["y"] ?>" r="<?= $cp["r"] ?>"
									data-n="<?= $cp["n"] ?>" data-n24="<?= $cp["n24"] ?>" data-arc="<?= $cp["arc"] ?>" data-tip="<?= tohtml(json_encode($cp["tip"])) ?>" role="button" aria-label="<?= tohtml($cp["label"]) ?>" tabindex="-1"/>
							<?php } ?>
						</g>
					</svg>

					<div class="cs-map-legend">
						<div class="cs-map-legend-title"><?= tohtml(_("Attack types")) ?></div>
						<?php foreach ($cs_kinds as $k => $label) { ?>
							<div class="cs-map-legend-row">
								<span class="cs-map-swatch k-<?= $k ?>"></span><?= tohtml($label) ?>
								<span class="cs-map-legend-n" data-n="<?= (int) $cs_kind_totals[$k] ?>" data-n24="<?= (int) $cs_kind_totals_24h[$k] ?>"><?= number_format((int) $cs_kind_totals[$k]) ?></span>
							</div>
						<?php } ?>
						<?php if ($cs_server !== null) { ?>
							<div class="cs-map-legend-row cs-map-legend-server"><span class="cs-map-swatch is-server"></span><?= tohtml(_("This server")) ?></div>
						<?php } ?>
					</div>

					<div class="cs-map-top">
						<div class="cs-map-controls">
							<?php // Shown by the page's script, which also runs the motion it stops ?>
							<button type="button" class="cs-map-pause js-cs-map-pause" aria-label="<?= tohtml(_("Pause the animation")) ?>" data-pause="<?= tohtml(_("Pause the animation")) ?>" data-play="<?= tohtml(_("Play the animation")) ?>" hidden><i class="fas fa-pause" aria-hidden="true"></i></button>
							<div class="cs-map-range" role="group" aria-label="<?= tohtml(_("Period")) ?>">
								<button type="button" class="js-cs-map-range" data-range="24h" aria-pressed="false"><?= tohtml(_("24 hours")) ?></button>
								<button type="button" class="js-cs-map-range is-active" data-range="7d" aria-pressed="true"><?= tohtml(_("7 days")) ?></button>
							</div>
						</div>
						<div class="cs-map-total">
							<span class="cs-map-total-n js-cs-map-total" data-n="<?= $cs_count_7d ?>" data-n24="<?= $cs_count_24h ?>"><?= number_format($cs_count_7d) ?></span>
							<span class="js-cs-map-sub" data-n="<?= tohtml(sprintf(_("attacks from %d countries"), $cs_n_countries)) ?>" data-n24="<?= tohtml(sprintf(_("attacks from %d countries"), count($cs_countries_24h))) ?>"><?= tohtml(sprintf(_("attacks from %d countries"), $cs_n_countries)) ?></span>
						</div>
					</div>

					<?php // The details shown here are also the dot's own name, so this box is for the eye only ?>
					<div class="cs-map-tip" aria-hidden="true" hidden></div>
				</div>
				<p class="cs-empty u-mt10">
					<?= tohtml(_("Where the attacks CrowdSec caught came from (by the place of the address, from GeoLite2). Point at a dot or tap it for details; with the keyboard, Tab to the map and use the arrow keys.")) ?>
					<?php if ($cs_unplaced > 0) { ?>
						<?= tohtml(sprintf(_("%d more had no known place."), $cs_unplaced)) ?>
					<?php } ?>
				</p>
			</div>
		<?php } ?>

