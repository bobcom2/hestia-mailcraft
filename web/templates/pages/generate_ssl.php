<div class="container">

	<form id="main-form" name="v_generate_csr" method="post">
		<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
		<input type="hidden" name="generate" value="generate">

		<div class="form-container">
			<h1 class="u-mb20"><?= tohtml( _("Generate Self-Signed SSL Certificate")) ?></h1>
			<?php show_alert_message($_SESSION); ?>
			<div class="u-mb10">
				<label for="v_domain" class="form-label"><?= tohtml( _("Domain")) ?></label>
				<input type="text" class="form-control" name="v_domain" id="v_domain" value="<?= tohtml(trim($v_domain, "'")) ?>">
			</div>
			<div class="u-mb10">
				<label for="v_aliases" class="form-label"><?= tohtml( _("Aliases")) ?></label>
				<textarea class="form-control" name="v_aliases" id="v_aliases"><?= tohtml(trim($v_aliases, "'")) ?></textarea>
			</div>
			<div class="u-mb10">
				<label for="v_email" class="form-label">
					<?= tohtml( _("Email")) ?>
					<span class="optional">(<?php print _("Optional"); ?>)</span>
				</label>
				<input type="email" class="form-control" name="v_email" id="v_email" value="<?= tohtml(trim($v_email, "'")) ?>">
			</div>
			<div class="u-mb10">
				<label for="v_country" class="form-label">
					<?= tohtml( _("Country")) ?>
					<span class="optional">(<?= tohtml( _("ISO 3166-1 alpha-2 two-letter code")) ?>)</span>
				</label>
				<input type="text" class="form-control" name="v_country" id="v_country" value="<?= tohtml(trim($v_country, "'")) ?>">
			</div>
			<div class="u-mb10">
				<label for="v_state" class="form-label">
					<?= tohtml( _("State / Province")) ?>
				</label>
				<input type="text" class="form-control" name="v_state" id="v_state" value="<?= tohtml(trim($v_state, "'")) ?>">
			</div>
			<div class="u-mb10">
				<label for="v_locality" class="form-label">
					<?= tohtml( _("City / Locality")) ?>
				</label>
				<input type="text" class="form-control" name="v_locality" id="v_locality" value="<?= tohtml(trim($v_locality, "'")) ?>">
			</div>
			<div class="u-mb20">
				<label for="v_org" class="form-label">
					<?= tohtml( _("Organization")) ?>
				</label>
				<input type="text" class="form-control" name="v_org" id="v_org" value="<?= tohtml(trim($v_org, "'")) ?>">
			</div>
			<div class="u-mb20">
				<label for="v_org_unit" class="form-label">
					<?= tohtml( _("Organization Unit")) ?>
				</label>
				<input type="text" class="form-control" name="v_org_unit" id="v_org_unit" maxlength="64" value="<?= tohtml(trim($v_org_unit, "'")) ?>"<?php if (!empty($v_org_units)) echo ' list="v_org_units"'; ?>>
				<?php if (!empty($v_org_units)) { ?>
					<datalist id="v_org_units">
						<?php foreach ($v_org_units as $unit_name) { ?><option value="<?= tohtml($unit_name) ?>"></option><?php } ?>
					</datalist>
					<small class="form-text"><?= tohtml(_("Your organization's units in the directory are offered.")) ?></small>
				<?php } ?>
			</div>
			<div class="u-mb20">
				<label for="v_key_algo" class="form-label"><?= tohtml( _("Key Type")) ?></label>
				<select class="form-select" name="v_key_algo" id="v_key_algo">
					<option value="ecdsa-256" <?php if ($v_key_algo === "ecdsa-256") echo 'selected'; ?>>ECDSA P-256 (<?= tohtml(_("recommended")) ?>)</option>
					<option value="ecdsa-384" <?php if ($v_key_algo === "ecdsa-384") echo 'selected'; ?>>ECDSA P-384</option>
					<option value="rsa" <?php if ($v_key_algo === "rsa") echo 'selected'; ?>>RSA 4096</option>
				</select>
			</div>
			<div>
				<button type="submit" class="button" name="generate">
					<?= tohtml( _("Generate")) ?>
				</button>
			</div>
		</div>

	</form>

</div>
