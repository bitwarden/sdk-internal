import BitwardenSdk
import Foundation

let TEST_EMAIL = "test@bitwarden.com"
let TEST_PASSWORD = "asdfasdfasdf"
let TEST_PIN = "1234"

let PRIVATE_KEY =
    "2.kmLY8NJVuiKBFJtNd/ZFpA==|qOodlRXER+9ogCe3yOibRHmUcSNvjSKhdDuztLlucs10jLiNoVVVAc+9KfNErLSpx5wmUF1hBOJM8zwVPjgQTrmnNf/wuDpwiaCxNYb/0v4FygPy7ccAHK94xP1lfqq7U9+tv+/yiZSwgcT+xF0wFpoxQeNdNRFzPTuD9o4134n8bzacD9DV/WjcrXfRjbBCzzuUGj1e78+A7BWN7/5IWLz87KWk8G7O/W4+8PtEzlwkru6Wd1xO19GYU18oArCWCNoegSmcGn7w7NDEXlwD403oY8Oa7ylnbqGE28PVJx+HLPNIdSC6YKXeIOMnVs7Mctd/wXC93zGxAWD6ooTCzHSPVV50zKJmWIG2cVVUS7j35H3rGDtUHLI+ASXMEux9REZB8CdVOZMzp2wYeiOpggebJy6MKOZqPT1R3X0fqF2dHtRFPXrNsVr1Qt6bS9qTyO4ag1/BCvXF3P1uJEsI812BFAne3cYHy5bIOxuozPfipJrTb5WH35bxhElqwT3y/o/6JWOGg3HLDun31YmiZ2HScAsUAcEkA4hhoTNnqy4O2s3yVbCcR7jF7NLsbQc0MDTbnjxTdI4VnqUIn8s2c9hIJy/j80pmO9Bjxp+LQ9a2hUkfHgFhgHxZUVaeGVth8zG2kkgGdrp5VHhxMVFfvB26Ka6q6qE/UcS2lONSv+4T8niVRJz57qwctj8MNOkA3PTEfe/DP/LKMefke31YfT0xogHsLhDkx+mS8FCc01HReTjKLktk/Jh9mXwC5oKwueWWwlxI935ecn+3I2kAuOfMsgPLkoEBlwgiREC1pM7VVX1x8WmzIQVQTHd4iwnX96QewYckGRfNYWz/zwvWnjWlfcg8kRSe+68EHOGeRtC5r27fWLqRc0HNcjwpgHkI/b6czerCe8+07TWql4keJxJxhBYj3iOH7r9ZS8ck51XnOb8tGL1isimAJXodYGzakwktqHAD7MZhS+P02O+6jrg7d+yPC2ZCuS/3TOplYOCHQIhnZtR87PXTUwr83zfOwAwCyv6KP84JUQ45+DItrXLap7nOVZKQ5QxYIlbThAO6eima6Zu5XHfqGPMNWv0bLf5+vAjIa5np5DJrSwz9no/hj6CUh0iyI+SJq4RGI60lKtypMvF6MR3nHLEHOycRUQbZIyTHWl4QQLdHzuwN9lv10ouTEvNr6sFflAX2yb6w3hlCo7oBytH3rJekjb3IIOzBpeTPIejxzVlh0N9OT5MZdh4sNKYHUoWJ8mnfjdM+L4j5Q2Kgk/XiGDgEebkUxiEOQUdVpePF5uSCE+TPav/9FIRGXGiFn6NJMaU7aBsDTFBLloffFLYDpd8/bTwoSvifkj7buwLYM+h/qcnfdy5FWau1cKav+Blq/ZC0qBpo658RTC8ZtseAFDgXoQZuksM10hpP9bzD04Bx30xTGX81QbaSTNwSEEVrOtIhbDrj9OI43KH4O6zLzK+t30QxAv5zjk10RZ4+5SAdYndIlld9Y62opCfPDzRy3ubdve4ZEchpIKWTQvIxq3T5ogOhGaWBVYnkMtM2GVqvWV//46gET5SH/MdcwhACUcZ9kCpMnWH9CyyUwYvTT3UlNyV+DlS27LMPvaw7tx7qa+GfNCoCBd8S4esZpQYK/WReiS8=|pc7qpD42wxyXemdNPuwxbh8iIaryrBPu8f/DGwYdHTw="

let MASTER_KEY_WRAPPED_USER_KEY =
    "2.u2HDQ/nH2J7f5tYHctZx6Q==|NnUKODz8TPycWJA5svexe1wJIz2VexvLbZh2RDfhj5VI3wP8ZkR0Vicvdv7oJRyLI1GyaZDBCf9CTBunRTYUk39DbZl42Rb+Xmzds02EQhc=|rwuo5wgqvTJf3rgwOUfabUyzqhguMYb3sGBjOYqjevc="

// PBKDF2 600k, V1 wrapped account state.
// Used by reinit tests that need a V1 client whose user key matches
// the V1 user key used to mint the captured upgrade-token vectors below.
let TEST_VECTOR_USER_ID_V1 = "060000fb-0922-4dd3-b170-6e15cb5df8c8"
let TEST_VECTOR_KDF_ITERATIONS_V1: UInt32 = 600_000

let TEST_VECTOR_PRIVATE_KEY_V1 =
    "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4="

let TEST_VECTOR_MASTER_KEY_WRAPPED_USER_KEY_V1 =
    "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE="

// V2 wrapped account state and as the expected user key after V1→V2 reinit.
let TEST_VECTOR_USER_KEY_V2_B64 =
    "pQEEAlCxZkKFDpp70P5mWPmOjf3xAzoAARF5BIQDBAUGIFggCFcd6XLISUfLaITyU9yimrYHacdS5XhBayO2663jdSUB"

let TEST_VECTOR_PRIVATE_KEY_V2 =
    "7.g1gdowE6AAEReQMZARwEULFmQoUOmnvQ/mZY+Y6N/fGhBVgYe16rmgYXX3Orgo6y5U5Z8eb+JHTGfcivWQTR+1rVWtHJhEm8G/AtE78Ud3S8qxZmstUKhC5u9xgPvx2e8Fe8QL80Dv0WoEsy0XEb+5EFd8xDlu7OBuCVv2MaoJ/XzAkbpn9IT1vMCPhvRuaktIWMNrQgJ1jnmqjTGObftA02sHnj938tLRNfilw8ln/PBO2GBZQVzTUYfnc+mBeedGyZAxhSxyUwtFB8h3HC/t9BGtLT/bm83Df8rwTc+rGFL5r+T6vczQ+6hvF6kKpUb37XwgLEDsc+J4UTb+4zHaDcTioOYq6Hki8PrsN9PWL57nkhRMi3fKgfz8GDtY+pjp7D9HYV6OMuveSK9l+h16enJwiFDy6XEx+eth4aHPT5hybnOfTWbkEIhUmPD3K2JKvUUxeL9Z6e1EtSylVitO4Lit485KYaY8VASW4MnAzPOUQVwZ4jowHr5X8g0jVtHiLeUuOwDGcqjO/q6//tkiCwjW/W79jk4eqMtqPbOl0XelYVmM4KZCslPZ+2IYS56g/gl8Q2Oj9UGq7QJCsZvV9rBNa4wS3uC9atoWWRqO2PTWkVTurakkK3Fc9VP2bC1lJaWoWVjYpyJJVZh77ktpD3VrFdrT62+de0iaWUAtAr/1ALToNzoTYu3ihyGb6FZMN//XLTKk8GhZGVCluEDClHnziBxCX7Qg/0HRiU7EjsYGhpFnmG2XkvZQb9Pds8gucTbmbUeVfjXZ/IOLm16G/tdit2VIf80zcsvhgxTYys4Cm12N+62fM3aT5L9lqWvBYOMDksy00/3uLPzWbLFWbKItaC1c+bceGS7UDrLim6Pm/Voo2jXCi6EHpXX2/THrJybRDwqmQi7UVWXR3aPx//q9busEXxRyeu0m4lq2AjhQWhOvfPjpJzNX1hRE9Bu7UKYJhUF6DAsXFFKpob0LoARpcjGLFLcO61yV6He2nQFAa+ULXxhrKbISzqO3Q2xMs2p3jQ4Ctm0T+03w9Y5/Yf1qNKaL6AayA2nf0thYgh+OHNEnnkFwvBnTyB5B32E+/cUy7bb3329Pz7h+ruLo5IhGZM5GiEjF4vOSZmZJZ1t2eR4U7oxX0VTpwFPPBUQ3O7A5C2l0g/pGCFda4QlgR5qRA09kaAd9VBSJbQABGH0zWlXNPAjPQ6M9CxxTv9lM/72RSzTvnJqjQNpWGQjYuTi++EN5QZ37Nmlcw9eSa6X1C97ADndWV46dlFowUUDXiczi+Q0bZmFtpvkRg0TWlicS/cURLIfpG7sGwgqIis5R4haQ+RDB1+4oC0xmncWqy7vMESW6trh+icEL2PybwGPnzdngUqEIw5fG9huX3BmxbJjukSjWWk2CH8AaY2lHRXttzpOhpfP9c1cmrwXXUuHwTFMiKdmdwSqGbgebUP25kB9priXO88Jri3Wb739KRV5M2k6/9AspCwpOqlKN6MZm2vElNI+cXSWMHeX3666p4ALr7Vu7+q7iw4s4cO09MMJWsaiTaZBsVRhdoocsej+091JM/yJ29TVDJEMp2vEiia8HQ4k2bH9W9XCB71cpygRMYTFRDJ3Yjly4MYg7whBQnkeu8IYagCY6UZ60V73qhKRZJKuiV6ZTC+objnMPMmi9Kd05WmYFab8ZDP8s4yhU0WJNXdZGwpX7pnoi0T+g/y94sfZNGs5QuKgNEX"

let TEST_VECTOR_SIGNING_KEY_V2 =
    "7.g1gcowE6AAEReQMYZQRQsWZChQ6ae9D+Zlj5jo398aEFWBhuyrTAdu+3y8YJWlKBfdotEItt7r6hGOJZBXJck5n99qNAKrGsn/anHAgVFNV8qbyMrh3X+hyF7F4yVDo2GLUckq91RK5oUCIjrjkZRPhuE4oKYcR0sAr6SM7JLXj/E+VyTNk5vyN3oluI8gMsuKqErWFqJC9pAhAXM8V8ju/x4f64IkA68NkWe3p0av6reJBaSrKjgMmP/fGtSegx2EMDnAu7BMf3p0VL3NJrFWOqyRhReJoVvxjXHqZryGuf81h3G7aPWoAUJNTLy1kYuqM6uEOgHo2Te8BKviM5I5sK8QDbc+8TgL9JNqckcDDnlYNhZLNpMlCr2OSgAMzKib4QP+Jf92jl4rtkpZ5MbQ7ZV8r5ojCZbbbRIKWGbILpHlgiyR3QlgoBYStlQ6PSDY8muSrYAWhT5ACecs2N7tsMAF+ri2I085YEbzYy7mioR39hKAcTAvQKumlYxBalam8Ic4JA2cma5V6SISknYP9XKjtzqJQrS9umLsK3kjr+aHvhhB3nCQhtKcwq+lQnTGHTYLlZx57ReJil3aGQeEA7SJR3QhGWRhM8TTxI9npIbOZ92/EMlWcVzuxBAK9/g5iYc2Eq/4HeodiQmJDXf6+wmzW8h5XfJsCkGOvHIr8BQpZEaC9NNAeMhDrJGYntV6NtsPLbM2x++dZR3drf8FtKO7jUd83b5O/FB8jwHto9WqEVNiIVZYeGJcRgbrzkngv9PGZWkqaAwrID7ZkA1etsjo3hnMKDAYKawujAOcz6QiPMg0GcSJIKWHtSU9pE0xnbevHxFbCgcuQVZ1EpeMx4p7UwYtstAgJkUs2vcLE1qWi2vaCDltDXmnGRWbDbl4atY1wjk1lrOQ9WNqNw8+dvOpay8V++EO3NovbflWvLb+OCM/iVDzkBYJ9GJ1mJ3QT2gPMrEmUWGCJZdGdemSoqzHDp6WSBelvuqCFxr7XRk+LjqVxNe5aZayucYkm7xYEmI6ygL9rticjYjot0imeMbEVZNz7QYtuOh385Y9ajArkK7KpwPy0Zfmqd8o2xh8Ov9pcw2PlZYwfCw808Namdi33SZRJgVt8lErk87hd0qNxdAY5vk9KPUmdNTLsMJ2+nWuNqgH6hPHijxOwi5TlaRERMZdepoq7LjLvW9QPpHtSDh28YSPSdWo4Dpc0kQlXttUu6KSmzMlelPNRPNafXK3tnAlyxTBGo1PEQymJWJAqLTWgEF4ai13QDjZnkcXR60XXRMu55fK2hoicND+rI9ienV0Q5ICM7RPNuEdiOTtd89cKO1CtD3wDiR+L3fy+PV+rSgz5uMYIXAetEmmHKV4NrIOxNJmzryoFcoCg9jjFYZqjUM3Mo//fC4Kx1r3lFhO6Md0pjcOzW91e3p4Qq7FKgxBisViKBJiqySVaLCCm711mLU0Pjz4RGyErUWamKr1CXaha8d90tbQsQyHkHf6aLtYYCsnUR+W/zjUFwIaPxjL03G8j/Csm+BqtD8YIoxdVSkMj8DMeVKrZ+LwM2FKi3+XMNYos1n8E+VY7HQKhqrWCMDzyVQdwal3iLKw4ropoGofgJ/jL8evbOCRRZ83GJOHqRgAK9jvhq16IeEYdGLx10W7CF2HDz/QmkcoDtpWtkvRCgPMV/Ze2r2+dujl8PHfY8kM6sWKPxPNww2vYBy1VnIn5x6FRBNNfh6e5I/jXkD1gCs906pCdXBP07288FnFq7NOKpasyVxpEACo7NAo/XwQQaME8ipVvnH0T5TDnhhkCLKrx5Z8N2gUKmfAfeTgOPs0EgQ0+mrK7tUJ7KsU1TBPLhS+DzqHA75IV/zOMbzaM1DhO++2E73bOwIZZ7JKWAJUFSJBudfedH1xMBvKFRAm8n1HOAASKipROmfTYglMDRHwgdtdxpqw=="

let TEST_VECTOR_SECURITY_STATE_V2 =
    "hFgfpAE4LwMYPARQ4U+qZoCNBWUiIlNiFn5JQToAATh/AqBKoWd2ZXJzaW9uAlkJdDsOl100vYeeW7/w7HI6pIrT8fve/1CjwFDPfxIpsEeTTVSVaIcrDCb2sdS6DL6yaT8jAQfdNvFDcP9j+W3Yint5AU9G/VueXhoMzCyE0OZKKN5N+yupYYzvvQp2Kvl7liBo3FKz/e6T7oV3RJ31tD5j8qqKeS66jKauQqpFsHHGnIxmdwEOZVNDqruiKafXW6grKMFi1FAOsHGNtTIq+/jPNHxNrewfKAI76/Tlmt28qPk8jna9G3XqD0v5h2UPc9UqMgB1qPwQSQuONXU3N2HpBJ/Y82E4YI3F+bpzSg3niGpfbVUxPXrKyEwit5ORf5LE8t6Mi1jQvzJTehd7I8ZH3k6uanFoaxTe4unX1bBwWVL7U/ybAQVipSBBRCiaxgxCWTN/yAxVpRBGZYWLkaLF7ueW+8mA6D9+Z2/nF07neLP0fbm1iykuOw9N8W1PqwIzcBGfpZA86fP4CUeNpW1CYR7ESoHJwemvv1T4lhdq8CsTMjeAB6sJs6SWj3cYTvn6DyQdRUcU0tP+ttN+9NOgofROuuUPbAmk1tE+oGcXHYl/OV/7cATm4FC/+mOlUessBl3F82nFw8iNXXVA9afwW1UIJTJH3UVCjYJOiIlrrydJRxzOZeJfuGbaqR1nHfvJ+cfuLKXcWGlg+d7Pgd0Ag+zgpNCDGRx1/+zn4YUZZTgd7tPQH+qWCyNzAVGLUIgvDiVIM4vuLsi9eYFeYODwWMOc2rDGdflVTpvY1x+Bjlag6rfNikpclECIOHM755We4DdDBzvzG+Trv5Zj3WdJRQvpHmlr/FuRMYzUsFLRiVuzVHsd2cMHg4ePvOa1wsDU7SGrUJiONXLH0B0ZBXTEm6auNoCu8Hr8pjkSy8De9RjgyTlHK6M50qpTRPtQhRnyDCSTH1P6l7qHAKsF6X8E7VyByrPSmVu3oX7hqArPMu5ow3Rk6LF4iLqGS4V8KHE43YwVylhwE4VhWwLoeyif0JAIkxqaxc3OldbjPD6YYL0DzOY0HgSiHShnuNKBdrSbDamSN76DbBUIdiqWoeSarhMLdEzzb6824gsD/ukIVMvd5Q9RvbGasokLQA3x2fnrbzRSoYr1koZ5kXDyKhbwPFJ1gcN6XySjHRCePU09Dm7dbYRKhsZ5JG2Q4KoMMp44I83sbN2Wx6XvOIg4WkLUKDcJs27gyWheuRlvZR/VjKmfiMOrImq+5rluLcJsVbYl3gK06PFEjvew5qWW/lxCBDGysb4Ti9jgtFf+/AqpUWFoAfcbeYF8k3pZuDNQBt/OabTQLYFWqYLXI3iAhjO6Vyar9d2548FDD9vK8i1q9XlrkcfLNohypu+iWNOdZsE/0/P3RQdvbvwASTqlE8zoTMr/gzBjRA3TQjHvXgKQrHaC/A+b1US8oPov6Kg763oSwa/EAooqwwEwAOM7cr2tI/uaDcG9cMiwvOSKa7a8FDzaAAAyocTsYCNknIziKE1KPcCMlArZsveh1XL1Kka+8qMHO/ktYaxLch8IHYO7i+vkYAjBWkVo4GrYvSyD9Oo1w1O9b5jJ8Z7xL8xDP9x4roOarRSruSEm5JzHQcwtTgPcFalBlmW9T2NbeST20TK26rNhJstWZ3QpLbSpI1jmnK1teZXSA0apE57VKmPGX0yfpdhoySJDJ6ChYUrf0yingrdR4IrW/u4+Tu5iur28kRSLl7Y4l1HDhcKbj+rPR/6EPL8ZyxuveED5u4D59yZ/3lTuyx0I7oecpXtbKWxGNtMXafRItE18xPpC0Ubczf4EWzr29zrS0ll4Pk9Rr8P9PHFADGxbjzwq3jIKbihMUmbEpkAAlg6RR28mzip1kJ44zFiQ7Iu53pIjUZc/fsbZmThBs1y08xFMf9IV/XHCNznbGpxo2EG41eajIU60vTJBbv61f+K8MdTMWt+ID+DF4l7Ml4OmnjnmSd+nLG6R6Nump6dftSlA+lqHBC46c4gANJW5zJg9M04KHxUuNThnuwqpzMyCOCrWV/pmlAVoIczh0ipxVmPU6dWYfEnhEhar/UVP6IRN3ob5E1WsQUCK93SFKpPdBs2PxI3TN5vO2IDFKddoFVTcSaDhwRx5BmgyBb1svRUAXe9EQFdENHnv8tyGELuWhE5+tT3R+WavR9riE08OYKwxWlXPMTy773H8011h8IPCQrRnisHHR11ZaRokmETGugk4H4P/OUJXNh0Z+WAFMfvGLJyUAJP9cD1XovKETSypqM+4ybgWpEZAuJnljVdTu7ZvmtBkywBgQL5yUvD449dwKQwdescLPudWzxCZjoSOODBChhFiDUTbEsqt7Aes+eceo4TPlouzi7zkgYpy87hbCFlEsVNKMn+lxI2bWyxKOxuTORupLHu4MHJjum8IB0+SDyHLhzda6C8ogdeDPzjiLyWsCF1PWN3wKMURY2VfQs0w9Qb+RxUaxFHi81CMvEjSRWDEY3S8GoZb5vCy3x1NCcsa3V560fm7u2j7D8wKd6UaLl+Z24WYHCAgTPuYc+wY1pIPKlxIQ8ekbRQtfUXfcuHEbskmOuOWguX1V0+jWAYxr4M7busv/kXv7a8Mc9OWlEDbLsDjWGAgIOm6yPwV2BCluTTmiCuk8XQAWm9zhPcBnhc/5F6lOD9HrfRTZ0JkrrAbqftf5CQ1s30ZeUfOmOkUH8T/8tDFdJ4mgFDcSh4mEQkBo+ZGv5vBEeecNKqY4mzdmEfMtLTwgUfnHdBh3osmj9bymu/jCUgpN3j2rxDdlHrln+748EnUXbj6IJeFKBQhNG/qLXxpNNuWzQ1/DbYD1kNYAUpPEc19kmbqOJw4CowEPx7DFLrYQCowE6Zsf7zmf6ac2L8yozfY7WQpXryr+2Crjzi4X4B2NgtmDq8Xo6NQ6FSA62qKR7Bg167agu+JQf1WY+2iukEbRVNZ2UOdSESTpAdq25UDhGZ84KgLmODBXl/L8PM/Qdevhlg8h096yDX32Ad8IfWkvtOM8ap1As5nqbskdaMQ/OXIHt04iAfJadHKIp1af0H+WzsJMVL8iRGMaajCfqmZCUt0L/qhsP4JnpbKO+ZvBMUoicEfAJgGqUt/rKMaW99Tjb/MQbO7H2T9FkzXFgrX6AuEv3A++ktVCRASGiQoao+uw+Ht+glxdpWjxsnZ7QAMTFlqd4KHjpumys3S4+ryB0WKlcnU2O/8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAANFicw"

let TEST_VECTOR_SIGNED_PUBLIC_KEY_V2 =
    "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"

// Captured V2 upgrade-token vectors
let VALID_UPGRADE_TOKEN_WRAPPED_UK1 =
    "7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEULFmQoUOmnvQ/mZY+Y6N/fGhBVgYgUyr3KwZvsXCF5TOQ80u1A0nl5kafCSHWFCr1ENvhJ5W66Iy0AMqrZ9KLlCBNaCSRF7eAXO1aXf71eYE6b836ubAOdF5FS85ohjaySEfav2f52GcT/VarfGQlmXkahLEpyoGB/LWfmj3Nw=="

let VALID_UPGRADE_TOKEN_WRAPPED_UK2 =
    "2.4jPuHAB6HrnQAq2arCkiLQ==|nUAFXUp60v/hAh+qwjq1TqltFGjotkT7NSGhz7/y3bYQRevzvOUZvEUrw/30d7MRWv6nBYYf73dXjIGDtqsf/tzpYcQRHgfyUWtrT+Kv2Ok=|amC94qKYGFGUDUSQMJcTPcHHjMq+pAebNd2eDk8efWM="

let MISMATCHED_UPGRADE_TOKEN_WRAPPED_UK1 =
    "7.g1g+owE6AAEReQN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUPDQ2DjDnI14PW23v8b0GQehBVgYncrn0Orw7dOK0mH+VVaSRWz3x6JJFEIiWFD2Ui4TeeENrGC0P9iCvlutrS0wCCpM+gMvAwLkidBeiNOAJ0TV9gXiKSCFCuyu+/Tuw49D/G3vp5cnxS2hbe7Q62ubI1/EGmL8yjgOnuMwSg=="

let MISMATCHED_UPGRADE_TOKEN_WRAPPED_UK2 =
    "2.kMXLlusmgVa3j6HZ9IL02g==|cNAewMA4BsenXjQyawhYwVpgpZHgLhIvNQeoAf6+eA8QbQpzfKYM+sPqQO7JeEMStJfn/6yewPVd+S/lADOnxUElZIUyGZeD1Ifmh2vXMb8=|cwSUXxHoYWGus1U36IuZAYTtxWAK0f8CA7cOYfqlh9k="

/// In-memory `StateBridgeForeignImpl` for tests. Mirrors `makeStateBridge()`
/// from the WASM e2e tests.
actor InMemoryStateBridge: StateBridgeForeignImpl {
    private var userKey: SymmetricCryptoKey?
    private var userKeyId: KeyId?
    private var persistentPinEnvelope: PasswordProtectedKeyEnvelope?
    private var ephemeralPinEnvelope: PasswordProtectedKeyEnvelope?
    private var encryptedPin: EncString?
    private var pinLength: UInt32?
    private var v2UpgradeToken: V2UpgradeToken?
    private var accountCryptographicState: WrappedAccountCryptographicState?
    private var masterpasswordUnlockData: MasterPasswordUnlockData?
    private var webauthnPrfUnlockData: WebAuthnPrfUnlockData?
    private var kdfConfig: Kdf?
    private var v2EncryptedMigrationsGracePeriodStart: V2EncryptedMigrationsGracePeriodStart?
    private var localAccountSettings: SealedLocalAccountSettings?

    func setUserKey(value: SymmetricCryptoKey) { userKey = value }
    func getUserKey() -> SymmetricCryptoKey? { userKey }
    func clearUserKey() { userKey = nil }

    func setUserKeyId(value: KeyId) { userKeyId = value }
    func getUserKeyId() -> KeyId? { userKeyId }
    func clearUserKeyId() { userKeyId = nil }

    func setPersistentPinEnvelope(value: PasswordProtectedKeyEnvelope) { persistentPinEnvelope = value }
    func getPersistentPinEnvelope() -> PasswordProtectedKeyEnvelope? { persistentPinEnvelope }
    func clearPersistentPinEnvelope() { persistentPinEnvelope = nil }

    func setEphemeralPinEnvelope(value: PasswordProtectedKeyEnvelope) { ephemeralPinEnvelope = value }
    func getEphemeralPinEnvelope() -> PasswordProtectedKeyEnvelope? { ephemeralPinEnvelope }
    func clearEphemeralPinEnvelope() { ephemeralPinEnvelope = nil }

    func setEncryptedPin(value: EncString) { encryptedPin = value }
    func getEncryptedPin() -> EncString? { encryptedPin }
    func clearEncryptedPin() { encryptedPin = nil }

    func setPinLength(value: UInt32) { pinLength = value }
    func getPinLength() -> UInt32? { pinLength }
    func clearPinLength() { pinLength = nil }

    func setV2UpgradeToken(value: V2UpgradeToken) { v2UpgradeToken = value }
    func getV2UpgradeToken() -> V2UpgradeToken? { v2UpgradeToken }
    func clearV2UpgradeToken() { v2UpgradeToken = nil }

    func setAccountCryptographicState(value: WrappedAccountCryptographicState) { accountCryptographicState = value }
    func getAccountCryptographicState() -> WrappedAccountCryptographicState? { accountCryptographicState }
    func clearAccountCryptographicState() { accountCryptographicState = nil }

    func setMasterpasswordUnlockData(value: MasterPasswordUnlockData) { masterpasswordUnlockData = value }
    func getMasterpasswordUnlockData() -> MasterPasswordUnlockData? { masterpasswordUnlockData }
    func clearMasterpasswordUnlockData() { masterpasswordUnlockData = nil }

    func setWebauthnPrfUnlockData(value: WebAuthnPrfUnlockData) { webauthnPrfUnlockData = value }
    func getWebauthnPrfUnlockData() -> WebAuthnPrfUnlockData? { webauthnPrfUnlockData }
    func clearWebauthnPrfUnlockData() { webauthnPrfUnlockData = nil }

    func setKdfConfig(value: Kdf) { kdfConfig = value }
    func getKdfConfig() -> Kdf? { kdfConfig }
    func clearKdfConfig() { kdfConfig = nil }

    func setV2EncryptedMigrationsGracePeriodStart(value: V2EncryptedMigrationsGracePeriodStart) { v2EncryptedMigrationsGracePeriodStart = value }
    func getV2EncryptedMigrationsGracePeriodStart() -> V2EncryptedMigrationsGracePeriodStart? { v2EncryptedMigrationsGracePeriodStart }
    func clearV2EncryptedMigrationsGracePeriodStart() { v2EncryptedMigrationsGracePeriodStart = nil }

    func setLocalAccountSettings(value: SealedLocalAccountSettings) { localAccountSettings = value }
    func getLocalAccountSettings() -> SealedLocalAccountSettings? { localAccountSettings }
    func clearLocalAccountSettings() { localAccountSettings = nil }
}

final class MockTokenProvider: ClientManagedTokens {
    func getAccessToken() async -> String? { nil }
}

/// Builds a `Client` with a registered `InMemoryStateBridge` and an initialized
/// crypto state, mirroring `makeInitializedPasswordmanagerClient` from the WASM
/// e2e tests.
func makeInitializedClient(stateBridge: InMemoryStateBridge) async throws -> Client {
    // A fresh handle has no active profile, so no setting reads as administrator-forced.
    let client = Client(tokenProvider: MockTokenProvider(), settings: nil, managedSettings: ManagedSettingsBindingClient())
    client.kmStateBridge().registerBridgeImpl(bridgeImpl: stateBridge)

    let req = InitUserCryptoRequest(
        userId: "00000000-0000-0000-0000-000000000000",
        kdfParams: .pbkdf2(iterations: 100_000),
        email: TEST_EMAIL,
        accountCryptographicState: .v1(privateKey: PRIVATE_KEY),
        method: .masterPasswordUnlock(
            password: TEST_PASSWORD,
            masterPasswordUnlock: MasterPasswordUnlockData(
                kdf: .pbkdf2(iterations: 100_000),
                masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY,
                salt: TEST_EMAIL
            )
        ),
        upgradeToken: nil
    )

    try await client.crypto().initializeUserCrypto(req: req)
    return client
}

/// The master password unlock of the account of `makeInitializedClient`, with `password`.
func masterPasswordUnlock(password: String) -> InitUserCryptoMethod {
    .masterPasswordUnlock(
        password: password,
        masterPasswordUnlock: MasterPasswordUnlockData(
            kdf: .pbkdf2(iterations: 100_000),
            masterKeyWrappedUserKey: MASTER_KEY_WRAPPED_USER_KEY,
            salt: TEST_EMAIL
        )
    )
}

/// A new `Client` on `stateBridge`, unlocked with `method` on the account of
/// `makeInitializedClient`, as after an app restart.
func makeClientUnlockedWith(
    stateBridge: InMemoryStateBridge,
    method: InitUserCryptoMethod
) async throws -> Client {
    let client = Client(tokenProvider: MockTokenProvider(), settings: nil, managedSettings: ManagedSettingsBindingClient())
    client.kmStateBridge().registerBridgeImpl(bridgeImpl: stateBridge)

    let req = InitUserCryptoRequest(
        userId: "00000000-0000-0000-0000-000000000000",
        kdfParams: .pbkdf2(iterations: 100_000),
        email: TEST_EMAIL,
        accountCryptographicState: .v1(privateKey: PRIVATE_KEY),
        method: method,
        upgradeToken: nil
    )

    try await client.crypto().initializeUserCrypto(req: req)
    return client
}

/// Builds a V1 `Client` matching the `test_bitwarden_com_account` Rust fixture
/// (PBKDF2 600k, V1 wrapped account state). The resulting in-memory V1 user key
/// is the one used to mint `VALID_UPGRADE_TOKEN_WRAPPED_UK*`.
func makeV1InitializedClient(stateBridge: InMemoryStateBridge) async throws -> Client {
    let client = Client(tokenProvider: MockTokenProvider(), settings: nil, managedSettings: ManagedSettingsBindingClient())
    client.kmStateBridge().registerBridgeImpl(bridgeImpl: stateBridge)

    let req = InitUserCryptoRequest(
        userId: TEST_VECTOR_USER_ID_V1,
        kdfParams: .pbkdf2(iterations: TEST_VECTOR_KDF_ITERATIONS_V1),
        email: TEST_EMAIL,
        accountCryptographicState: .v1(privateKey: TEST_VECTOR_PRIVATE_KEY_V1),
        method: .masterPasswordUnlock(
            password: TEST_PASSWORD,
            masterPasswordUnlock: MasterPasswordUnlockData(
                kdf: .pbkdf2(iterations: TEST_VECTOR_KDF_ITERATIONS_V1),
                masterKeyWrappedUserKey: TEST_VECTOR_MASTER_KEY_WRAPPED_USER_KEY_V1,
                salt: TEST_EMAIL
            )
        ),
        upgradeToken: nil
    )

    try await client.crypto().initializeUserCrypto(req: req)
    return client
}

/// Builds a V2 `Client` matching the `test_bitwarden_com_account_v2` Rust fixture
/// (Argon2id, V2 wrapped account state, user key seeded via `DecryptedKey`).
func makeV2InitializedClient(stateBridge: InMemoryStateBridge) async throws -> Client {
    let client = Client(tokenProvider: MockTokenProvider(), settings: nil, managedSettings: ManagedSettingsBindingClient())
    client.kmStateBridge().registerBridgeImpl(bridgeImpl: stateBridge)

    let req = InitUserCryptoRequest(
        userId: TEST_VECTOR_USER_ID_V1,
        kdfParams: .argon2id(iterations: 6, memory: 32, parallelism: 4),
        email: TEST_EMAIL,
        accountCryptographicState: makeV2AccountCryptographicState(),
        method: .decryptedKey(decryptedUserKey: TEST_VECTOR_USER_KEY_V2_B64),
        upgradeToken: nil
    )

    try await client.crypto().initializeUserCrypto(req: req)
    return client
}

/// V2 wrapped account state from the test vectors. Decrypts only when
/// paired with the V2 user key (`TEST_VECTOR_USER_KEY_V2_B64`).
func makeV2AccountCryptographicState() -> WrappedAccountCryptographicState {
    .v2(
        privateKey: TEST_VECTOR_PRIVATE_KEY_V2,
        signedPublicKey: TEST_VECTOR_SIGNED_PUBLIC_KEY_V2,
        signingKey: TEST_VECTOR_SIGNING_KEY_V2,
        securityState: TEST_VECTOR_SECURITY_STATE_V2
    )
}

/// Builds a `V2UpgradeToken` from the captured valid wrapped strings. Pairs
/// with the V1 user key derived from `makeV1InitializedClient`.
func makeValidUpgradeToken() -> V2UpgradeToken {
    V2UpgradeToken(
        wrappedUserKey1: VALID_UPGRADE_TOKEN_WRAPPED_UK1,
        wrappedUserKey2: VALID_UPGRADE_TOKEN_WRAPPED_UK2
    )
}

/// Structurally valid `V2UpgradeToken` whose wrapped keys are bound to unrelated
/// V1/V2 keys, so unwrapping with the V1 client's user key fails.
/// Useful both for the `InvalidUpgradeToken` test and as a placeholder where
/// reinit is expected to error out before unwrapping.
func makeMockUpgradeToken() -> V2UpgradeToken {
    V2UpgradeToken(
        wrappedUserKey1: MISMATCHED_UPGRADE_TOKEN_WRAPPED_UK1,
        wrappedUserKey2: MISMATCHED_UPGRADE_TOKEN_WRAPPED_UK2
    )
}
