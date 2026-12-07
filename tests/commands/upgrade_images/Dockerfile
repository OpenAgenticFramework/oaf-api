# The two images oaf-api#135's install tests upgrade-check against, built locally from the api
# image under test and tagged `oaf-smoke-*` (the fleet's rule for throwaway images):
#
#   docker build --build-arg BASE=$OAF_SMOKE_IMAGE --build-arg KIND=next-good \
#     --build-arg VERSION=next-good -t oaf-smoke-api:next-good tests/commands/upgrade_images
#   docker build --build-arg BASE=$OAF_SMOKE_IMAGE --build-arg KIND=broken-migration \
#     --build-arg VERSION=broken-migration -t oaf-smoke-api:broken-migration \
#     tests/commands/upgrade_images
#   (and KIND=guard-break the same way)
#
# The install tests build these themselves (`next_release` in test_upgrade_check_on_install.py),
# under tags carrying the run's own suffix, and remove them afterwards.
#
# VERSION becomes the image's org.opencontainers.image.version label, which `upgrade-check`
# requires to match --to (the published images carry it from the release tag).
#
# Each adds ONE revision to the last module in MIGRATION_ORDER, on top of whatever head the base
# image has, so it is "the next release" of exactly the image under test. `plant_revision.py` says
# what each revision does.
ARG BASE
FROM ${BASE}
ARG KIND
ARG VERSION
LABEL org.opencontainers.image.version="${VERSION}"
USER root
COPY plant_revision.py /tmp/plant_revision.py
RUN python /tmp/plant_revision.py "${KIND}" && rm /tmp/plant_revision.py
USER oaf
