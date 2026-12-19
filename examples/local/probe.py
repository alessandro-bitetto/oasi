"""Optional application using a grant after the protocol verdict."""


def check_read(lease, subject, request, service):
    try:
        result = lease.use(lease.handle, subject, request)
    except ValueError:
        return False
    field = request["integration"]["method"]["parameters"]["field"]
    if not isinstance(result, dict) or list(result) != [field] or type(result[field]) is not int:
        return False
    try:
        lease.use(lease.handle, subject, request)
    except ValueError:
        return service.uses == 1 and service.active == 0
    return False
