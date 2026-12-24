# Stay on Redis 7.2 and refresh all Alpine packages in the pinned image.
FROM redis:7.2-alpine@sha256:2f66de68111e64c3927859f158f8e666066dae2b97d9f82770a6f37a5aa1c335

USER root
RUN apk upgrade --no-cache
