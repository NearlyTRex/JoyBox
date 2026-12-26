# The identifier of a package list entry: the entry itself when a string, else its "id"
def get_package_id(pkg):
    if isinstance(pkg, str):
        return pkg
    return pkg.get("id", "")

# The id, name, description and category of a package list entry, a string entry
# naming itself with no description or category
def get_package_info(pkg):
    if isinstance(pkg, str):
        return {"id": pkg, "name": pkg, "description": "", "category": ""}
    return {
        "id": pkg.get("id", ""),
        "name": pkg.get("name", pkg.get("id", "")),
        "description": pkg.get("description", ""),
        "category": pkg.get("category", "")
    }

# The display names of a package list split by whether is_installed(pkg) holds,
# as the {"installed": [...], "missing": [...]} status an installer reports
def split_package_status(pkgs, is_installed):
    status = {"installed": [], "missing": []}
    for pkg in pkgs:
        status["installed" if is_installed(pkg) else "missing"].append(get_package_info(pkg)["name"])
    return status
