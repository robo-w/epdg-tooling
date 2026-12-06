#!/usr/bin/env python3

#
# Utility to display reduced information about a SIM card
# Based on https://gitea.osmocom.org/sim-card/pysim/src/branch/master/pySim-read.py
#
#
# Copyright (C) 2009  Sylvain Munaut <tnt@246tNt.com>
# Copyright (C) 2010  Harald Welte <laforge@gnumonks.org>
# Copyright (C) 2013  Alexander Chemeris <alexander.chemeris@gmail.com>
# Copyright (C) 2026  Robert Wittek
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#

import argparse
import logging

from pySim.cards import card_detect
from pySim.commands import SimCardCommands
from pySim.log import PySimLogger
from pySim.transport import argparse_add_reader_args, init_reader
from pySim.legacy.utils import dec_msisdn
from pySim.utils import dec_imsi

option_parser = argparse.ArgumentParser(
    description='Read IMSI information from a SIM card',
    formatter_class=argparse.ArgumentDefaultsHelpFormatter)
argparse_add_reader_args(option_parser)

# MCCs whose national numbering plans use three-digit MNCs.
THREE_DIGIT_MNC_MCCS = {
    '302',  # Canada
    '310', '311', '312', '313', '314', '315', '316',  # United States
    '330',  # Puerto Rico
    '334',  # Mexico
    '338',  # Jamaica
    '342', '344', '346', '348', '350', '352', '354', '356',
    '358', '360', '365', '366', '376',  # Caribbean
}


def parse_mcc_mnc(imsi: str) -> dict:
    """Split an IMSI into MCC, MNC, and MSIN."""
    if not imsi or len(imsi) < 5:
        return None

    mcc = imsi[:3]
    mnc_length = 3 if mcc in THREE_DIGIT_MNC_MCCS else 2
    msin_offset = 3 + mnc_length
    mnc = imsi[3:msin_offset]
    msin = imsi[msin_offset:]
    return {'mcc': mcc, 'mnc': mnc, 'msin': msin}


if __name__ == '__main__':
    opts = option_parser.parse_args()
    PySimLogger.setup(print, {logging.WARN: "\033[33m"})

    sl = init_reader(opts)
    try:
        sl.wait_for_card(timeout=5)
        scc = SimCardCommands(transport=sl)
        card = card_detect(scc)
        if card is None:
            print("Failed to detect a SIM card")
            raise SystemExit(1)

        print("Card type: %s" % card.name)
        card.read_aids()
        msisdn = None
        msisdn_path = ["3f00", "7f10", "6f40"]
        if card.file_exists(msisdn_path):
            msisdn_data, msisdn_sw = scc.read_record(msisdn_path, 1)
            if msisdn_sw == '9000':
                msisdn_info = dec_msisdn(msisdn_data)
                if msisdn_info and msisdn_info[2]:
                    msisdn = msisdn_info[2]

        if card.adf_present("usim"):
            _, sw = card.select_adf_by_aid("usim")
            if sw != '9000':
                print("Failed to select USIM application, response code = %s" % sw)
                raise SystemExit(1)

        data, sw = scc.read_binary("6f07")
        res = dec_imsi(data) if sw == '9000' else None
    finally:
        sl.disconnect()

    if sw == '9000':
        print("IMSI: %s" % (res,))
        imsi_parsed = parse_mcc_mnc(res)
        if imsi_parsed:
            print("  MCC: %s" % (imsi_parsed['mcc'],))
            print("  MNC: %s" % (imsi_parsed['mnc'],))
            print("  MSIN: %s" % (imsi_parsed['msin'],))
        if msisdn:
            print("MSISDN: %s" % msisdn)
        else:
            print("No MSISDN available")
    else:
        print("Failed to read IMSI, response code = %s" % (sw,))

    print("Done !\n")
