from generated.shop_pb2 import UnrelatedRequest


class OrderRequest:
    pass


def local_only():
    return OrderRequest()


def other_contract():
    return UnrelatedRequest()
