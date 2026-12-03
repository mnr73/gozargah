<script setup lang="ts">
/**
 * The Gozargah mark in its app-icon form (dark tile, two-tone mark). The geometry is copied from
 * design/icon/gozargah-app-icon.svg: when that file changes, change it here too (the unit test compares the paths).
 * The mark is drawn larger inside the tile than in the app icon (1.16 instead of .78: margins 12% at the sides, 6% top and bottom, centred): at 28-40 px the original padding
 * made it look small. Only the scale differs; the paths are the designer's. Ids carry a per-instance suffix so two logos on one page do not share a clip path.
 */
defineProps<{ size?: number }>();

const uid = Math.random().toString(36).slice(2, 8);
</script>

<template>
    <svg
        viewBox="0 0 256 256"
        :width="size ?? 28"
        :height="size ?? 28"
        role="img"
        aria-label="Gozargah"
        class="shrink-0"
    >
        <defs>
            <clipPath :id="`gzg-l-${uid}`"><path d="M0 0H122V256H0Z" /></clipPath>
            <g :id="`gzg-h-${uid}`" :clip-path="`url(#gzg-l-${uid})`" fill="none" stroke-width="24">
                <path d="M140 52 H82 Q56 52 56 78 V112 C56 160 88 200 146 232" />
                <path d="M110 210 V134 H78" />
            </g>
        </defs>
        <rect width="256" height="256" rx="56" fill="#0d1b24" />
        <g transform="translate(128 130) scale(1.16) translate(-128 -138)">
            <use :href="`#gzg-h-${uid}`" stroke="#3daee9" />
            <use :href="`#gzg-h-${uid}`" stroke="#e6f3fa" transform="matrix(-1 0 0 1 256 0)" />
        </g>
    </svg>
</template>
