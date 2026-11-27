# herdr, the terminal-native workspace/tab/pane manager. Fork-only: upstream dot
# dropped herdr for Rex, this fork still runs both (Rex is the terminal, herdr
# manages panes). The binary is a formula in packages/bundle; this component
# keeps the plugin list and the running server's config in sync.
__define_component herdr darwin optional "herdr"

# One GitHub owner/repository[/subdirectory] source per line; comments allowed.
HERDR_PLUGIN_SOURCES_FILE="${HOME}/.config/herdr/plugins.txt"

component_herdr_install() {
    __sync_herdr_plugins
}

component_herdr_update() {
    __sync_herdr_plugins
}

component_herdr_check() {
    __doctor_check --warn --hint "brew install herdr (packages/bundle) or remove the herdr config" \
        "herdr is installed" __command_exists herdr
    # herdr writes runtime files beside its config, so stow links the files
    # inside a real ~/.config/herdr (see STOW_SHARED_DIRECTORIES in stow.sh).
    __doctor_check --warn --hint "run: ${SCRIPT_NAME} stow" \
        "herdr config is stowed" __path_is_stowed .config/herdr/config.toml
}

# Install/update every plugin in plugins.txt, then reload the server config.
# Plugin installs are idempotent: herdr updates a source already installed.
__sync_herdr_plugins() {
    if ! __command_exists herdr; then
        __print_warning "herdr is not installed; skipping herdr plugins"
        return 0
    fi

    if [[ ! -f "$HERDR_PLUGIN_SOURCES_FILE" ]]; then
        __print_warning "herdr plugin list not found: ${HERDR_PLUGIN_SOURCES_FILE}"
        return 0
    fi

    local plugin_source failed=()
    __print_info "Installing and updating herdr plugins..."
    while IFS= read -r plugin_source || [[ -n "$plugin_source" ]]; do
        plugin_source="${plugin_source%%#*}"
        plugin_source="${plugin_source//[[:space:]]/}"
        [[ -z "$plugin_source" ]] && continue
        if herdr plugin install "$plugin_source" --yes >/dev/null; then
            __print_success "herdr plugin synced: ${plugin_source}"
        else
            __print_warning "herdr plugin failed: ${plugin_source}"
            failed+=("$plugin_source")
        fi
    done < "$HERDR_PLUGIN_SOURCES_FILE"

    if herdr status server >/dev/null 2>&1; then
        herdr server reload-config >/dev/null || true
    fi

    if (( ${#failed[@]} > 0 )); then
        __print_warning "Some herdr plugins failed: ${failed[*]}"
        return 1
    fi
    __print_success "herdr plugins are up to date"
}
