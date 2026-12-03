/** @type {import("prettier").Config} */
export default {
    semi: true,
    singleQuote: false,
    tabWidth: 4,
    trailingComma: "all",
    printWidth: 100,
    plugins: ["@trivago/prettier-plugin-sort-imports"],
    importOrder: [
        "^vue$",
        "^vue-router$",
        "<THIRD_PARTY_MODULES>",
        "^~icons/(.*)$",
        "^@/components/(.*)$",
        "^@/(.*)$",
        "^[./]",
    ],
    importOrderSeparation: true,
    importOrderSortSpecifiers: true,
    importOrderParserPlugins: ["typescript", "decorators-legacy"],
};
