package ro.alacrity.wgdirector.address;

/**
 * How a requested remote network maps onto router / client addresses.
 *
 * <ul>
 *   <li>Single IP (/32), e.g. 10.20.30.5/32: routerAddress = "{ptpRouterAddress}/32",
 *       routerNetwork = "10.20.30.5", clientAddress = "10.20.30.5/32".</li>
 *   <li>Subnet (prefix &lt;= 31), e.g. 10.20.30.0/24: routerAddress = first usable host with
 *       prefix ("10.20.30.1/24"), routerNetwork = null, clientAddress = second usable host
 *       with prefix ("10.20.30.2/24"). For /31 the two addresses of the pair.</li>
 * </ul>
 *
 * @param remoteCidr canonical network, host bits cleared, e.g. "10.20.30.0/24"
 */
public record AddressPlan(String remoteCidr, String routerAddress, String routerNetwork, String clientAddress) {
}
